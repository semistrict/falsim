// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel-side /dev/falsim-cov BPF kfunc bridge.
 *
 * Maps the e820/DT-reserved coverage control region (falsim_shared.cov_addr,
 * falsim_shared.cov_size) into kernel virtual memory and registers generic BPF
 * kfuncs callable from tracing, kprobe, uprobe, tracepoint, and raw_tp eBPF
 * programs:
 *
 *   - bpf_falsim_probe(name__str) / bpf_falsim_probe_buf(name, name__sz) / bpf_falsim_probe_id(symbol_id)
 *   - bpf_falsim_probe_max(name__str, val) / bpf_falsim_probe_max_buf(name, name__sz, val) / bpf_falsim_probe_max_id(symbol_id, val)
 *   - bpf_falsim_state_set(slot, val) / bpf_falsim_state_clear(slot)
 *   - bpf_falsim_fail(id__str, msg__str) / bpf_falsim_fail_buf(id__str, msg, msg__sz) / bpf_falsim_fail_id(symbol_id, msg__str) / bpf_falsim_fail_id_buf(symbol_id, msg, msg__sz)
 *   - bpf_falsim_point(void)
 *
 * Concurrency: userspace maps the same backing RAM shared via /dev/falsim-cov
 * while BPF programs can fire in arbitrary context (syscall, page fault,
 * softirq, hardirq, KVM vCPU ioctl, or nested probe). Every update to the
 * coverage region is strictly lockless and atomic, matching the userspace ABI
 * in crates/falsim-vmm/src/coverage.rs and sdk/c/falsim.h.
 */

#include <linux/atomic.h>
#include <linux/falsim_sdk.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/bug.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kprobes.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/types.h>
#include <asm/barrier.h>
#include <asm/hypervisor.h>

#include "falsim_common.h"

#if IS_ENABLED(CONFIG_BPF_SYSCALL) && IS_ENABLED(CONFIG_DEBUG_INFO_BTF)

/*
 * Coverage region ABI constants matching crates/falsim-vmm/src/coverage.rs
 * and sdk/c/falsim.h (layout version 4).
 */
#define FALSIM_COV_CONTROL_LEN		0x30000U
#define FALSIM_COV_MAGIC		0x564f4346U	/* "FCOV" */
#define FALSIM_COV_VERSION		4U

#define FALSIM_COV_HDR_MAGIC		0U
#define FALSIM_COV_HDR_VERSION		4U
#define FALSIM_COV_HDR_NAMES_USED	32U
#define FALSIM_COV_HDR_SITES_FULL	36U
#define FALSIM_COV_HDR_NAMES_FULL	40U
#define FALSIM_COV_HDR_NOW_NS		72U
#define FALSIM_COV_HDR_EVENTS_USED	80U
#define FALSIM_COV_HDR_STATIC_SYMBOLS	120U
#define FALSIM_COV_STATE_SLOTS		32U
#define FALSIM_COV_HDR_STATE_ACTIVE	128U
#define FALSIM_COV_HDR_STATE_SLOTS	160U

#define FALSIM_COV_SYM_SITES_OFFSET	0x1000U
#define FALSIM_COV_SYM_SITES		1024U
#define FALSIM_COV_SITES_OFFSET		0x9000U
#define FALSIM_COV_SITE_SIZE		32U
#define FALSIM_COV_SITES		1024U
#define FALSIM_COV_NAMES_OFFSET		0x11000U
#define FALSIM_COV_NAMES_LEN		0x7000U
#define FALSIM_COV_EVENTS_OFFSET	0x18000U
#define FALSIM_COV_EVENT_SIZE		24U
#define FALSIM_COV_EVENTS		4096U

#define FALSIM_SITE_HASH		0U
#define FALSIM_SITE_NAME_OFF		8U
#define FALSIM_SITE_NAME_LEN		12U
#define FALSIM_SITE_KIND		14U
#define FALSIM_SITE_STATE		15U
#define FALSIM_SITE_CALLS		16U
#define FALSIM_SITE_HITS		24U

#define FALSIM_EV_HASH			0U
#define FALSIM_EV_TIME			8U
#define FALSIM_EV_BUCKET		16U
#define FALSIM_EV_FLAGS			17U
#define FALSIM_EV_FLAG_SYMBOL_ID	1U

#define FALSIM_KIND_PROBE		1U
#define FALSIM_KIND_MAX			4U
#define FALSIM_MAX_HASH_SALT		0x4d41585f50524f42ULL
#define FALSIM_NO_NAME			0xffffffffU

#define FALSIM_BPF_NAME_MAX		256U
#define FALSIM_BPF_FAIL_ID_MAX		64U
#define FALSIM_BPF_FAIL_ID_SCAN_MAX	1024U
#define FALSIM_BPF_FAIL_MSG_MAX		160U
#define FALSIM_BPF_FAIL_PREFIX		"falsim-sdk 1 always fail "

static_assert(sizeof(atomic_t) == sizeof(u32));
static_assert(sizeof(atomic64_t) == sizeof(u64));
static_assert(FALSIM_COV_SYM_SITES_OFFSET + FALSIM_COV_SYM_SITES * FALSIM_COV_SITE_SIZE ==
	      FALSIM_COV_SITES_OFFSET);
static_assert(FALSIM_COV_SITES_OFFSET + FALSIM_COV_SITES * FALSIM_COV_SITE_SIZE ==
	      FALSIM_COV_NAMES_OFFSET);
static_assert(FALSIM_COV_NAMES_OFFSET + FALSIM_COV_NAMES_LEN ==
	      FALSIM_COV_EVENTS_OFFSET);
static_assert(FALSIM_COV_EVENTS_OFFSET + FALSIM_COV_EVENTS * FALSIM_COV_EVENT_SIZE ==
	      FALSIM_COV_CONTROL_LEN);

/*
 * Kernel virtual mapping of the 160 KiB /dev/falsim-cov control region
 * (write-back cacheable, matching virtio-fs DAX and userspace mmap).
 * NULL when the node has no coverage region or failed header validation.
 */
static u8 *falsim_cov_base __ro_after_init;

/* Re-entrancy guard for bpf_falsim_point() so nested probes cannot recurse. */
static atomic_t falsim_bpf_point_busy = ATOMIC_INIT(0);

static notrace u64 falsim_cov_hash(const char *name, size_t len)
{
	u64 h = 0xcbf29ce484222325ULL;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (u8)name[i];
		h *= 0x100000001b3ULL;
	}
	return h ? h : 1ULL;
}

static notrace u64 falsim_cov_max_hash(const char *name, size_t len)
{
	u64 h = falsim_cov_hash(name, len) ^ FALSIM_MAX_HASH_SALT;

	return h ? h : 1ULL;
}

static notrace u8 falsim_cov_bucket(u64 count)
{
	if (count == 0)
		return 0;
	if (count <= 3)
		return (u8)(1U << (count - 1));
	if (count <= 7)
		return 1U << 3;
	if (count <= 15)
		return 1U << 4;
	if (count <= 31)
		return 1U << 5;
	if (count <= 127)
		return 1U << 6;
	return 1U << 7;
}

static notrace void falsim_u8_fetch_or(u8 *ptr, u8 bits)
{
	u8 old = READ_ONCE(*ptr);

	while ((old & bits) != bits) {
		if (try_cmpxchg(ptr, &old, (u8)(old | bits)))
			break;
	}
}

static notrace void falsim_cov_write_name(u8 *cov, u8 *entry, const char *name,
					  size_t len)
{
	u32 used = (u32)atomic_read((atomic_t *)(cov + FALSIM_COV_HDR_NAMES_USED));
	u32 off = FALSIM_NO_NAME;

	if (len > 0xffffU)
		len = 0xffffU;

	if (used < FALSIM_COV_NAMES_LEN) {
		u32 at = (u32)atomic_fetch_add_relaxed(
			(int)len, (atomic_t *)(cov + FALSIM_COV_HDR_NAMES_USED));

		if (at <= FALSIM_COV_NAMES_LEN &&
		    len <= FALSIM_COV_NAMES_LEN - at) {
			memcpy(cov + FALSIM_COV_NAMES_OFFSET + at, name, len);
			off = at;
		} else {
			atomic_inc((atomic_t *)(cov + FALSIM_COV_HDR_NAMES_FULL));
		}
	} else {
		atomic_inc((atomic_t *)(cov + FALSIM_COV_HDR_NAMES_FULL));
	}

	/*
	 * Publish the name bytes before making SITE_NAME_LEN non-zero and
	 * releasing SITE_NAME_OFF, so a concurrent host or userspace reader
	 * never observes half-written name bytes (even when off == 0).
	 */
	smp_wmb();
	WRITE_ONCE(*(u16 *)(entry + FALSIM_SITE_NAME_LEN), (u16)len);
	smp_store_release((u32 *)(entry + FALSIM_SITE_NAME_OFF), off);
}

static notrace u8 *falsim_cov_site(u8 *cov, u64 hash, const char *name,
				   size_t len, u8 kind)
{
	u32 start = (u32)(hash % FALSIM_COV_SITES);
	u32 i;

	for (i = 0; i < FALSIM_COV_SITES; i++) {
		u8 *e = cov + FALSIM_COV_SITES_OFFSET +
			((start + i) % FALSIM_COV_SITES) * FALSIM_COV_SITE_SIZE;
		u64 *slot = (u64 *)(e + FALSIM_SITE_HASH);
		u64 h = smp_load_acquire(slot);

		if (h == 0) {
			if (try_cmpxchg(slot, &h, hash)) {
				falsim_cov_write_name(cov, e, name, len);
				falsim_u8_fetch_or(e + FALSIM_SITE_KIND, kind);
				return e;
			}
		}
		if (h == hash) {
			falsim_u8_fetch_or(e + FALSIM_SITE_KIND, kind);
			return e;
		}
	}
	atomic_inc((atomic_t *)(cov + FALSIM_COV_HDR_SITES_FULL));
	return NULL;
}

static notrace void falsim_cov_log_event(u8 *cov, u64 key, u8 bucket, u8 flags)
{
	u32 cur = (u32)atomic_read((atomic_t *)(cov + FALSIM_COV_HDR_EVENTS_USED));
	u32 idx;
	u8 *ev;
	u64 now;

	if (cur == U32_MAX)
		return;
	idx = (u32)atomic_fetch_add_relaxed(
		1, (atomic_t *)(cov + FALSIM_COV_HDR_EVENTS_USED));
	if (idx >= FALSIM_COV_EVENTS)
		return;

	ev = cov + FALSIM_COV_EVENTS_OFFSET + idx * FALSIM_COV_EVENT_SIZE;
	now = READ_ONCE(*(const u64 *)(cov + FALSIM_COV_HDR_NOW_NS));
	WRITE_ONCE(*(u64 *)(ev + FALSIM_EV_TIME), now);
	WRITE_ONCE(*(u8 *)(ev + FALSIM_EV_BUCKET), bucket);
	WRITE_ONCE(*(u8 *)(ev + FALSIM_EV_FLAGS), flags);
	smp_store_release((u64 *)(ev + FALSIM_EV_HASH), key);
}

static notrace int falsim_cov_record_probe_id(u32 symbol_id)
{
	u8 *cov = READ_ONCE(falsim_cov_base);
	u8 *e;
	u64 was;
	u8 b;

	if (!cov)
		return -ENODEV;
	if (symbol_id >= FALSIM_COV_SYM_SITES)
		return -EINVAL;

	e = cov + FALSIM_COV_SYM_SITES_OFFSET + symbol_id * FALSIM_COV_SITE_SIZE;
	falsim_u8_fetch_or(e + FALSIM_SITE_KIND, FALSIM_KIND_PROBE);
	was = (u64)atomic64_fetch_add_relaxed(
		1, (atomic64_t *)(e + FALSIM_SITE_HITS));
	b = falsim_cov_bucket(was + 1);
	if (b != falsim_cov_bucket(was))
		falsim_cov_log_event(cov, (u64)symbol_id + 1ULL, b,
				     FALSIM_EV_FLAG_SYMBOL_ID);
	return 0;
}

static notrace int falsim_cov_record_probe_max_id(u32 symbol_id, u64 val)
{
	u8 *cov = READ_ONCE(falsim_cov_base);
	u8 *e;
	u64 cur, now, ts;
	u64 *hits;
	u64 *calls;

	if (!cov)
		return -ENODEV;
	if (symbol_id >= FALSIM_COV_SYM_SITES)
		return -EINVAL;

	e = cov + FALSIM_COV_SYM_SITES_OFFSET + symbol_id * FALSIM_COV_SITE_SIZE;
	falsim_u8_fetch_or(e + FALSIM_SITE_KIND, FALSIM_KIND_MAX);

	now = READ_ONCE(*(const u64 *)(cov + FALSIM_COV_HDR_NOW_NS));
	hits = (u64 *)(e + FALSIM_SITE_HITS);
	calls = (u64 *)(e + FALSIM_SITE_CALLS);
	cur = READ_ONCE(*hits);
	while (val > cur) {
		if (try_cmpxchg(hits, &cur, val)) {
			ts = READ_ONCE(*calls);
			while (now > ts && !try_cmpxchg(calls, &ts, now))
				;
			smp_store_release((u8 *)(e + FALSIM_SITE_STATE), (u8)1);
			return 0;
		}
	}
	if (cur == 0 && smp_load_acquire((u8 *)(e + FALSIM_SITE_STATE)) == 0) {
		ts = READ_ONCE(*calls);
		if (ts == 0)
			try_cmpxchg(calls, &ts, now);
		smp_store_release((u8 *)(e + FALSIM_SITE_STATE), (u8)1);
	}
	return 0;
}

static notrace int falsim_cov_record_probe(const char *name, size_t max_len)
{
	u8 *cov = READ_ONCE(falsim_cov_base);
	size_t len;
	u64 hash, was;
	u8 *e;
	u8 b;

	if (!cov)
		return -ENODEV;
	if (!name || !max_len)
		return -EINVAL;
	len = strnlen(name, min_t(size_t, max_len, FALSIM_BPF_NAME_MAX + 1));
	if (!len)
		return -EINVAL;
	if (len > FALSIM_BPF_NAME_MAX)
		return -ENAMETOOLONG;

	hash = falsim_cov_hash(name, len);
	e = falsim_cov_site(cov, hash, name, len, FALSIM_KIND_PROBE);
	if (!e)
		return -ENOSPC;

	was = (u64)atomic64_fetch_add_relaxed(
		1, (atomic64_t *)(e + FALSIM_SITE_HITS));
	b = falsim_cov_bucket(was + 1);
	if (b != falsim_cov_bucket(was))
		falsim_cov_log_event(cov, hash, b, 0U);
	return 0;
}

static notrace int falsim_cov_record_probe_max(const char *name, size_t max_len,
					       u64 val)
{
	u8 *cov = READ_ONCE(falsim_cov_base);
	size_t len;
	u64 hash, cur, now, ts;
	u8 *e;
	u64 *hits;
	u64 *calls;

	if (!cov)
		return -ENODEV;
	if (!name || !max_len)
		return -EINVAL;
	len = strnlen(name, min_t(size_t, max_len, FALSIM_BPF_NAME_MAX + 1));
	if (!len)
		return -EINVAL;
	if (len > FALSIM_BPF_NAME_MAX)
		return -ENAMETOOLONG;

	hash = falsim_cov_max_hash(name, len);
	e = falsim_cov_site(cov, hash, name, len, FALSIM_KIND_MAX);
	if (!e)
		return -ENOSPC;

	now = READ_ONCE(*(const u64 *)(cov + FALSIM_COV_HDR_NOW_NS));
	hits = (u64 *)(e + FALSIM_SITE_HITS);
	calls = (u64 *)(e + FALSIM_SITE_CALLS);
	cur = READ_ONCE(*hits);
	while (val > cur) {
		if (try_cmpxchg(hits, &cur, val)) {
			/*
			 * Advance SITE_CALLS monotonically so an earlier winner
			 * resuming after a higher peak never regresses the peak
			 * timestamp backward.
			 */
			ts = READ_ONCE(*calls);
			while (now > ts && !try_cmpxchg(calls, &ts, now))
				;
			smp_store_release((u8 *)(e + FALSIM_SITE_STATE), (u8)1);
			return 0;
		}
	}
	if (cur == 0 && smp_load_acquire((u8 *)(e + FALSIM_SITE_STATE)) == 0) {
		/* Publish timestamp before flipping SITE_STATE to 1. */
		ts = READ_ONCE(*calls);
		if (ts == 0)
			try_cmpxchg(calls, &ts, now);
		smp_store_release((u8 *)(e + FALSIM_SITE_STATE), (u8)1);
	}
	return 0;
}

static notrace int falsim_bpf_emit_fail(const char *id, size_t id_max,
					const char *msg, size_t msg_max)
{
	static const char hex[] = "0123456789abcdef";
	char line[sizeof(FALSIM_BPF_FAIL_PREFIX) + FALSIM_BPF_FAIL_ID_MAX +
		  1 + FALSIM_BPF_FAIL_MSG_MAX + 1];
	size_t full_id_len, copy_len, msg_len, pos, i;
	u32 pid, tid;

	if (!falsim_running)
		return -ENODEV;
	if (!id || !id_max)
		return -EINVAL;

	full_id_len = strnlen(id, min_t(size_t, id_max, FALSIM_BPF_FAIL_ID_SCAN_MAX));
	if (!full_id_len)
		return -EINVAL;

	pos = sizeof(FALSIM_BPF_FAIL_PREFIX) - 1;
	memcpy(line, FALSIM_BPF_FAIL_PREFIX, pos);

	/*
	 * Preserve distinctness for invariant IDs longer than 64 bytes by
	 * keeping a 47-byte sanitized prefix plus "_" and a 16-hex-digit
	 * FNV-1a hash of the full ID (47 + 1 + 16 = 64 bytes), so failure
	 * deduplication and minimization never merge distinct long IDs and a
	 * detected violation is never dropped.
	 */
	copy_len = full_id_len <= FALSIM_BPF_FAIL_ID_MAX ?
		   full_id_len : (FALSIM_BPF_FAIL_ID_MAX - 17U);
	for (i = 0; i < copy_len; i++) {
		unsigned char c = (unsigned char)id[i];

		if (c <= 0x20 || c >= 0x7f)
			line[pos++] = '_';
		else
			line[pos++] = (char)c;
	}
	if (full_id_len > FALSIM_BPF_FAIL_ID_MAX) {
		u64 h = falsim_cov_hash(id, full_id_len);
		int shift;

		line[pos++] = '_';
		for (shift = 60; shift >= 0; shift -= 4)
			line[pos++] = hex[(h >> shift) & 0xfU];
	}

	msg_len = (msg && msg_max) ?
		  strnlen(msg, min_t(size_t, msg_max, FALSIM_BPF_FAIL_MSG_MAX)) : 0;
	if (msg_len) {
		line[pos++] = ' ';
		for (i = 0; i < msg_len; i++) {
			unsigned char c = (unsigned char)msg[i];

			if (c == '\n' || c == '\r' || c < 0x20 || c >= 0x7f)
				line[pos++] = ' ';
			else
				line[pos++] = (char)c;
		}
	}
	line[pos++] = '\n';

	/*
	 * Host SDK mark parsers ignore marks with pid == 1 (INIT_PID, reserved
	 * for falsim-init control messages). Map PID 1 to 0 (kernel) so kernel
	 * invariant violations detected while init is current still fail the run.
	 */
	pid = (current && current->tgid != 1) ? (u32)current->tgid : 0U;
	tid = current ? (u32)current->pid : 0U;
	return falsim_emit_trylock_mark(pid, tid, line, pos);
}

static notrace int falsim_bpf_emit_fail_id(u32 symbol_id, const char *msg,
					   size_t msg_max)
{
	char line[sizeof(FALSIM_BPF_FAIL_PREFIX) + 12 + 1 +
		  FALSIM_BPF_FAIL_MSG_MAX + 1];
	char digits[10];
	size_t pos, dlen = 0, msg_len, i;
	u32 val = symbol_id, pid, tid;

	if (!falsim_running)
		return -ENODEV;

	pos = sizeof(FALSIM_BPF_FAIL_PREFIX) - 1;
	memcpy(line, FALSIM_BPF_FAIL_PREFIX, pos);
	line[pos++] = '#';
	do {
		digits[dlen++] = (char)('0' + (val % 10U));
		val /= 10U;
	} while (val > 0 && dlen < sizeof(digits));
	while (dlen > 0)
		line[pos++] = digits[--dlen];

	msg_len = (msg && msg_max) ?
		  strnlen(msg, min_t(size_t, msg_max, FALSIM_BPF_FAIL_MSG_MAX)) : 0;
	if (msg_len) {
		line[pos++] = ' ';
		for (i = 0; i < msg_len; i++) {
			unsigned char c = (unsigned char)msg[i];

			if (c == '\n' || c == '\r' || c < 0x20 || c >= 0x7f)
				line[pos++] = ' ';
			else
				line[pos++] = (char)c;
		}
	}
	line[pos++] = '\n';

	pid = (current && current->tgid != 1) ? (u32)current->tgid : 0U;
	tid = current ? (u32)current->pid : 0U;
	return falsim_emit_trylock_mark(pid, tid, line, pos);
}

__bpf_kfunc_start_defs();

/**
 * bpf_falsim_probe_id() - Record a direct-indexed SymbolId probe hit in /dev/falsim-cov.
 * @symbol_id: Up-front canonical SymbolId index (0..1023).
 */
__bpf_kfunc notrace int bpf_falsim_probe_id(u32 symbol_id)
{
	return falsim_cov_record_probe_id(symbol_id);
}

/**
 * bpf_falsim_probe_max_id() - Record a direct-indexed SymbolId max-probe value.
 * @symbol_id: Up-front canonical SymbolId index (0..1023).
 * @val: Observed unsigned 64-bit value.
 */
__bpf_kfunc notrace int bpf_falsim_probe_max_id(u32 symbol_id, u64 val)
{
	return falsim_cov_record_probe_max_id(symbol_id, val);
}

/**
 * bpf_falsim_fail_id() - Report an invariant violation addressed by SymbolId.
 * @symbol_id: Up-front canonical SymbolId index.
 * @msg__str: Constant NUL-terminated detail message (may be "").
 */
__bpf_kfunc notrace int bpf_falsim_fail_id(u32 symbol_id, const char *msg__str)
{
	return falsim_bpf_emit_fail_id(symbol_id, msg__str,
				       FALSIM_BPF_FAIL_MSG_MAX);
}

/**
 * bpf_falsim_fail_id_buf() - Report a SymbolId violation with a dynamic message.
 * @symbol_id: Up-front canonical SymbolId index.
 * @msg: BPF stack or map buffer holding a formatted message.
 * @msg__sz: Buffer length in bytes (stops at the first NUL byte if shorter).
 */
__bpf_kfunc notrace int bpf_falsim_fail_id_buf(u32 symbol_id, const char *msg,
					       u32 msg__sz)
{
	return falsim_bpf_emit_fail_id(symbol_id, msg, msg__sz);
}

/**
 * bpf_falsim_probe() - Record a named probe hit in /dev/falsim-cov.
 * @name__str: Constant NUL-terminated probe name (from BPF .rodata).
 *
 * Updates the site table and bucket-crossing event log locklessly with zero
 * VM exits, feeding directly into coverage guidance and trigger_probes.
 */
__bpf_kfunc notrace int bpf_falsim_probe(const char *name__str)
{
	return falsim_cov_record_probe(name__str, FALSIM_BPF_NAME_MAX + 1);
}

/**
 * bpf_falsim_probe_buf() - Record a named probe hit from a BPF buffer.
 * @name: Pointer to a BPF stack or map buffer containing the probe name.
 * @name__sz: Buffer length in bytes (stops at the first NUL byte if shorter).
 */
__bpf_kfunc notrace int bpf_falsim_probe_buf(const char *name, u32 name__sz)
{
	return falsim_cov_record_probe(name, name__sz);
}

/**
 * bpf_falsim_probe_max() - Record a continuous max progress value in /dev/falsim-cov.
 * @name__str: Constant NUL-terminated progress probe name (from BPF .rodata).
 * @val: Observed unsigned 64-bit value.
 */
__bpf_kfunc notrace int bpf_falsim_probe_max(const char *name__str, u64 val)
{
	return falsim_cov_record_probe_max(name__str, FALSIM_BPF_NAME_MAX + 1,
					   val);
}

/**
 * bpf_falsim_probe_max_buf() - Record a max progress value from a BPF buffer name.
 * @name: Pointer to a BPF stack or map buffer containing the probe name.
 * @name__sz: Buffer length in bytes (stops at the first NUL byte if shorter).
 * @val: Observed unsigned 64-bit value.
 */
__bpf_kfunc notrace int bpf_falsim_probe_max_buf(const char *name, u32 name__sz,
						 u64 val)
{
	return falsim_cov_record_probe_max(name, name__sz, val);
}

/**
 * bpf_falsim_state_set() - Set a zero-exit semantic state slot in /dev/falsim-cov.
 * @slot: Slot index in 0..31.
 * @val: 64-bit semantic state value.
 *
 * Kernel/KVM state slots automatically pair with userspace StateScope slots
 * during guided cluster exploration.
 */
__bpf_kfunc notrace int bpf_falsim_state_set(u32 slot, u64 val)
{
	u8 *cov = READ_ONCE(falsim_cov_base);

	if (!cov)
		return -ENODEV;
	if (slot >= FALSIM_COV_STATE_SLOTS)
		return -EINVAL;

	smp_store_release((u64 *)(cov + FALSIM_COV_HDR_STATE_SLOTS + slot * 8U),
			  val);
	smp_store_release((u8 *)(cov + FALSIM_COV_HDR_STATE_ACTIVE + slot),
			  (u8)1);
	return 0;
}

/**
 * bpf_falsim_state_clear() - Deactivate a semantic state slot in /dev/falsim-cov.
 * @slot: Slot index in 0..31.
 */
__bpf_kfunc notrace int bpf_falsim_state_clear(u32 slot)
{
	u8 *cov = READ_ONCE(falsim_cov_base);

	if (!cov)
		return -ENODEV;
	if (slot >= FALSIM_COV_STATE_SLOTS)
		return -EINVAL;

	smp_store_release((u8 *)(cov + FALSIM_COV_HDR_STATE_ACTIVE + slot),
			  (u8)0);
	return 0;
}

/**
 * bpf_falsim_fail() - Report a kernel-detected invariant violation.
 * @id__str: Constant NUL-terminated invariant identifier (from BPF .rodata).
 * @msg__str: Constant NUL-terminated detail message (may be "").
 *
 * Emits a synchronous `falsim-sdk 1 always fail <id> <msg>` mark to the
 * monitor so exploration and `falsim check` fail the branch cleanly.
 */
__bpf_kfunc notrace int bpf_falsim_fail(const char *id__str,
					const char *msg__str)
{
	return falsim_bpf_emit_fail(id__str, FALSIM_BPF_FAIL_ID_SCAN_MAX,
				    msg__str, FALSIM_BPF_FAIL_MSG_MAX);
}

/**
 * bpf_falsim_fail_buf() - Report an invariant violation with a dynamic message.
 * @id__str: Constant NUL-terminated invariant identifier (from BPF .rodata).
 * @msg: BPF stack or map buffer holding a formatted message (e.g. bpf_snprintf).
 * @msg__sz: Buffer length in bytes (stops at the first NUL byte if shorter).
 */
__bpf_kfunc notrace int bpf_falsim_fail_buf(const char *id__str,
					    const char *msg, u32 msg__sz)
{
	return falsim_bpf_emit_fail(id__str, FALSIM_BPF_FAIL_ID_SCAN_MAX,
				    msg, msg__sz);
}

/**
 * bpf_falsim_point() - Take a synchronous deterministic VM exit schedule point.
 *
 * Performs a zero-trace-record clock exit (matching userspace falsim_point())
 * so the monitor can preempt, step virtual time, or inject a mid-syscall crash
 * or timer event right at the hooked kernel site.
 */
__bpf_kfunc notrace int bpf_falsim_point(void)
{
	if (!falsim_running)
		return -ENODEV;
	if (atomic_cmpxchg(&falsim_bpf_point_busy, 0, 1) != 0)
		return -EBUSY;
	falsim_yield();
	atomic_set(&falsim_bpf_point_busy, 0);
	return 0;
}

__bpf_kfunc_end_defs();

NOKPROBE_SYMBOL(bpf_falsim_probe_id);
NOKPROBE_SYMBOL(bpf_falsim_probe_max_id);
NOKPROBE_SYMBOL(bpf_falsim_fail_id);
NOKPROBE_SYMBOL(bpf_falsim_fail_id_buf);
NOKPROBE_SYMBOL(bpf_falsim_probe);
NOKPROBE_SYMBOL(bpf_falsim_probe_buf);
NOKPROBE_SYMBOL(bpf_falsim_probe_max);
NOKPROBE_SYMBOL(bpf_falsim_probe_max_buf);
NOKPROBE_SYMBOL(bpf_falsim_state_set);
NOKPROBE_SYMBOL(bpf_falsim_state_clear);
NOKPROBE_SYMBOL(bpf_falsim_fail);
NOKPROBE_SYMBOL(bpf_falsim_fail_buf);
NOKPROBE_SYMBOL(bpf_falsim_point);

BTF_KFUNCS_START(falsim_kfunc_ids)
BTF_ID_FLAGS(func, bpf_falsim_probe_id, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_probe_max_id, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_fail_id)
BTF_ID_FLAGS(func, bpf_falsim_fail_id_buf)
BTF_ID_FLAGS(func, bpf_falsim_probe, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_probe_buf, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_probe_max, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_probe_max_buf, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_state_set, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_state_clear, KF_SPINLOCK_SAFE)
BTF_ID_FLAGS(func, bpf_falsim_fail)
BTF_ID_FLAGS(func, bpf_falsim_fail_buf)
BTF_ID_FLAGS(func, bpf_falsim_point)
BTF_KFUNCS_END(falsim_kfunc_ids)

static const struct btf_kfunc_id_set falsim_kfunc_set = {
	.owner	= THIS_MODULE,
	.set	= &falsim_kfunc_ids,
};

static int __init falsim_bpf_init(void)
{
	phys_addr_t cov_addr;
	u32 cov_size;
	int ret;

	if (!falsim_running)
		return 0;

	cov_addr = (phys_addr_t)READ_ONCE(falsim_shared.cov_addr);
	cov_size = READ_ONCE(falsim_shared.cov_size);
	if (cov_addr && cov_size >= FALSIM_COV_CONTROL_LEN) {
		u8 *base = memremap(cov_addr, FALSIM_COV_CONTROL_LEN,
				    MEMREMAP_WB);

		if (!base) {
			pr_warn("falsim-bpf: failed to map coverage region %pa+%u\n",
				&cov_addr, cov_size);
		} else {
			u32 magic = READ_ONCE(*(const u32 *)(base + FALSIM_COV_HDR_MAGIC));
			u32 ver = READ_ONCE(*(const u32 *)(base + FALSIM_COV_HDR_VERSION));

			if (magic == FALSIM_COV_MAGIC && ver == FALSIM_COV_VERSION) {
				falsim_cov_base = base;
			} else {
				pr_warn("falsim-bpf: unexpected coverage header magic=%#x ver=%u\n",
					magic, ver);
				memunmap(base);
			}
		}
	}

	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_UNSPEC, &falsim_kfunc_set);
	if (ret)
		pr_warn("falsim-bpf: register_btf_kfunc_id_set failed: %d\n", ret);
	return 0;
}
late_initcall(falsim_bpf_init);

#endif /* CONFIG_BPF_SYSCALL && CONFIG_DEBUG_INFO_BTF */

/* The existing BUGGIFY control word and branch seed govern syscall faults. */
int falsim_io_seed(u64 *seed)
{
#if IS_ENABLED(CONFIG_BPF_SYSCALL) && IS_ENABLED(CONFIG_DEBUG_INFO_BTF)
	if (falsim_cov_base) {
		*seed = READ_ONCE(*(u64 *)(falsim_cov_base + 24));
		return READ_ONCE(*(u32 *)(falsim_cov_base + 8)) != 0;
	}
#endif
	return -ENODEV;
}
