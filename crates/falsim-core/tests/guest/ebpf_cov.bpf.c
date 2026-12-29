/* SPDX-License-Identifier: MIT */
/*
 * Real eBPF tracing programs exercising Falsim's /dev/falsim-cov BPF kfunc
 * bridge (sdk/c/falsim-bpf.h) via fentry and raw_tp attachments.
 *
 * Compiled with:
 *   clang -O2 -g -target bpf -I sdk/c -c ebpf_cov.bpf.c -o ebpf_cov.bpf.o
 */
#include "falsim-bpf.h"

#define SEC(name) __attribute__((section(name), used))

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_snprintf)(char *str, unsigned int str_size, const char *fmt,
			    unsigned long long *data, unsigned int data_len) =
	(void *)165;

/* Shared configuration and hit counters stored in a writable .data array map. */
struct ebpf_cov_cfg {
	unsigned int target_pid;
	unsigned int fail_on_hit;
	unsigned int fail_buf_on_hit;
	unsigned int fail_long_id_mode;
	unsigned int point_on_hit;
	unsigned int clear_state_on_hit;
	unsigned int race_mode;
	unsigned int name_limit_mode;
	unsigned int sync_hits;
	unsigned int raw_tp_hits;
	unsigned int point_hits;
	int point_ret;
	int long_ok_ret;
	int long_over_ret;
	int long_max_over_ret;
	char name_256[256];
	char name_257[257];
	char pad[3];
};

/* Non-zero initializer guarantees placement in .data rather than .bss. */
volatile struct ebpf_cov_cfg cfg = {
	.target_pid = 1,
};

SEC("fentry/ksys_sync")
int on_ksys_sync(unsigned long long *ctx)
{
	unsigned int pid = (unsigned int)(bpf_get_current_pid_tgid() >> 32);
	unsigned int target = cfg.target_pid;
	unsigned int n;

	(void)ctx;
	if (target && pid != target)
		return 0;

	n = cfg.sync_hits + 1;
	cfg.sync_hits = n;

	bpf_falsim_probe("ebpf_fentry_sync");

	{
		char pbuf[16] = "ebpf_buf_sync";

		bpf_falsim_probe_buf(pbuf, sizeof(pbuf));
	}

	bpf_falsim_probe_max("ebpf_sync_depth", (unsigned long long)n * 10ULL);

	{
		char mbuf[20] = "ebpf_buf_max_depth";

		bpf_falsim_probe_max_buf(mbuf, sizeof(mbuf),
					 (unsigned long long)n * 100ULL);
	}

	bpf_falsim_state_set(24, (unsigned long long)n);
	if (cfg.clear_state_on_hit && n >= cfg.clear_state_on_hit)
		bpf_falsim_state_clear(24);

	if (cfg.race_mode)
		bpf_falsim_probe("ebpf_shared_race");

	if (cfg.name_limit_mode && n == 1) {
		cfg.long_ok_ret = bpf_falsim_probe_buf(
			(const char *)cfg.name_256, sizeof(cfg.name_256));
		cfg.long_over_ret = bpf_falsim_probe_buf(
			(const char *)cfg.name_257, sizeof(cfg.name_257));
		cfg.long_max_over_ret = bpf_falsim_probe_max_buf(
			(const char *)cfg.name_257, sizeof(cfg.name_257), 999ULL);
	}

	if (cfg.point_on_hit) {
		int pr = bpf_falsim_point();

		cfg.point_hits = cfg.point_hits + 1;
		if (pr != 0)
			cfg.point_ret = pr;
	}

	if (cfg.fail_on_hit && n == cfg.fail_on_hit)
		bpf_falsim_fail("ebpf_sync_invariant", "sync threshold exceeded");

	if (cfg.fail_buf_on_hit && n == cfg.fail_buf_on_hit) {
		char msg[48];
		unsigned long long args[1] = { (unsigned long long)n };

		bpf_snprintf(msg, sizeof(msg), "sync_hit=%llu", args, sizeof(args));
		bpf_falsim_fail_buf("ebpf_buf_invariant", msg, sizeof(msg));
	}

	if (cfg.fail_long_id_mode) {
		if (n == 1)
			bpf_falsim_fail(
				"ebpf_long_invariant_0123456789012345678901234567890123456789_aaaa_alpha",
				"first long id");
		else if (n == 2)
			bpf_falsim_fail(
				"ebpf_long_invariant_0123456789012345678901234567890123456789_aaaa_beta",
				"second long id");
	}

	return 0;
}

SEC("raw_tp/sys_enter")
int on_raw_tp_sys_enter(unsigned long long *ctx)
{
	unsigned int pid = (unsigned int)(bpf_get_current_pid_tgid() >> 32);
	unsigned int target = cfg.target_pid;

	(void)ctx;
	if (!target || pid != target)
		return 0;

	cfg.raw_tp_hits = cfg.raw_tp_hits + 1;
	bpf_falsim_probe("ebpf_raw_tp_sys_enter");
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
