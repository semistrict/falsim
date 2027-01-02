/* SPDX-License-Identifier: MIT */
/*
 * The Falsim SDK for C and C++: assertions and test marks a program writes
 * to /dev/falsim, which `falsim check` judges on every run it tries.
 * Outside Falsim there is no /dev/falsim and every call does nothing, so
 * the calls can stay in production code. sdk/README.md says what each
 * one means.
 *
 *	#include "falsim.h"
 *
 *	FALSIM_ALWAYS(balance == expected, "balance-conserved",
 *		      "balance=%ld expected=%ld", balance, expected);
 *	FALSIM_SOMETIMES(others > 0, "deposits-concurrent");
 *	FALSIM_UNREACHABLE("pay-after-close", "account %d", id);
 *	falsim_point();
 *
 * An id is a string literal without spaces. The message, a printf format
 * and its arguments, is optional and formatted only when written. Each
 * call site writes a pass or a hit once, and a failure or a miss once,
 * per process, since every write costs the VM an exit.
 *
 * Probes and BUGGIFY are plain stores into the coverage region,
 * /dev/falsim-cov, which costs no exit at all, so they can go in hot loops:
 *
 *	FALSIM_PROBE("recovery-complete");
 *	if (FALSIM_BUGGIFY("slow-commit"))
 *		usleep(100000);
 *	if (FALSIM_BUGGIFY_WITH_PROB("drop-reply", 0.01))
 *		return;
 *
 * A probe counts how often the program got there, which `falsim
 * explore` reads to tell a run that reached new code from one that did
 * not. BUGGIFY is true only where the exploring host turned it on: each
 * site is active in a branch or not, as a function of the branch's seed,
 * and an active site fires on a share of its calls.
 */
#ifndef FALSIM_SDK_H
#define FALSIM_SDK_H

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define FALSIM_DEVICE "/dev/falsim"
/* The same in a VM on a node, which mounts the node's image at /falsim. */
#define FALSIM_VM_DEVICE "/falsim/mark"
/* The device keeps a write of up to 4096 bytes as one mark. */
#define FALSIM_LINE_MAX 4000
/* What every line starts with: the SDK's word and the protocol version. */
#define FALSIM_PREFIX "falsim-sdk 1 "
/* An fd not opened yet, as opposed to -1, not there. */
#define FALSIM_UNOPENED (-2)

/* Opens the first of two paths that is there; -1 if neither is. */
static inline int falsim_open(const char *node, const char *vm, int flags)
{
	int fd = open(node, flags | O_CLOEXEC);

	return fd >= 0 ? fd : open(vm, flags | O_CLOEXEC);
}

/* The device, opened once per program; -1 outside Falsim. */
static inline int falsim_fd(void)
{
	static int fd = FALSIM_UNOPENED;
	int seen = __atomic_load_n(&fd, __ATOMIC_ACQUIRE);

	if (seen != FALSIM_UNOPENED)
		return seen;
	int opened = falsim_open(FALSIM_DEVICE, FALSIM_VM_DEVICE, O_WRONLY | O_APPEND);
	int expected = FALSIM_UNOPENED;

	if (!__atomic_compare_exchange_n(&fd, &expected, opened, 0, __ATOMIC_ACQ_REL,
					 __ATOMIC_ACQUIRE)) {
		/* Another thread opened it first. */
		if (opened >= 0)
			close(opened);
		return expected;
	}
	return opened;
}

/*
 * Writes one line in a single write: the prefix, `words`, and the message
 * `fmt` formats, if it is not empty, with its newlines made spaces.
 */
static inline void falsim_say(const char *words, const char *fmt, ...)
{
	int fd = falsim_fd();

	if (fd < 0)
		return;
	char line[FALSIM_LINE_MAX];
	int n = snprintf(line, sizeof line - 1, FALSIM_PREFIX "%s", words);

	if (n < 0)
		return;
	if (n > (int)sizeof line - 2)
		n = sizeof line - 2;

	/* The message, after a space. */
	if (fmt[0] != '\0' && n < (int)sizeof line - 3) {
		va_list ap;
		int start = n + 1;

		line[n] = ' ';
		va_start(ap, fmt);
		int m = vsnprintf(line + start, sizeof line - 1 - start, fmt, ap);
		va_end(ap);
		if (m > 0) {
			n = start + m;
			if (n > (int)sizeof line - 2)
				n = sizeof line - 2;
			for (char *c = line + start; c < line + n; c++) {
				if (*c == '\n')
					*c = ' ';
			}
		}
	}
	line[n++] = '\n';
	(void)!write(fd, line, n);
}

/* Whether this is the first time `bit` is set in `sent`. */
static inline int falsim_first(int *sent, int bit)
{
	return !(__atomic_fetch_or(sent, bit, __ATOMIC_RELAXED) & bit);
}

#define FALSIM_SENT_PASS 1
#define FALSIM_SENT_FAIL 2

/* `cond` holds every time the program gets here. */
#define FALSIM_ALWAYS(cond, id, ...)                                                   \
	do {                                                                           \
		static int falsim_sent_;                                               \
		if (cond) {                                                            \
			if (falsim_first(&falsim_sent_, FALSIM_SENT_PASS))             \
				falsim_say("always pass " id, "");                     \
		} else if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL)) {            \
			falsim_say("always fail " id, "" __VA_ARGS__);                 \
		}                                                                      \
	} while (0)

/* Some run should make `cond` true here. */
#define FALSIM_SOMETIMES(cond, id)                                                     \
	do {                                                                           \
		static int falsim_sent_;                                               \
		if (cond) {                                                            \
			if (falsim_first(&falsim_sent_, FALSIM_SENT_PASS))             \
				falsim_say("sometimes hit " id, "");                   \
		} else if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL)) {            \
			falsim_say("sometimes miss " id, "");                          \
		}                                                                      \
	} while (0)

/* No run should get here. */
#define FALSIM_UNREACHABLE(id, ...)                                                    \
	do {                                                                           \
		static int falsim_sent_;                                               \
		if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL))                     \
			falsim_say("unreachable " id, "" __VA_ARGS__);                 \
	} while (0)

/*
 * A schedule point: an exit where `falsim check` can switch to another
 * thread or hold this one up, with nothing written to the run's trace. Put
 * one where a switch matters but the code makes no system call, such as
 * between an atomic load and the store computed from it.
 */
static inline void falsim_point(void)
{
	int fd = falsim_fd();

	if (fd >= 0)
		(void)!write(fd, "", 0);
}

/* How a test ended. */
enum falsim_result { FALSIM_PASS, FALSIM_FAIL, FALSIM_SKIP };

/* A test named `name`, which may have spaces, starts. */
static inline void falsim_test_begin(const char *name)
{
	falsim_say("test-begin", "%s", name);
}

/* The test named `name` ended as `result` says. */
static inline void falsim_test_end(const char *name, enum falsim_result result)
{
	const char *words = "test-end fail";

	switch (result) {
	case FALSIM_PASS:
		words = "test-end pass";
		break;
	case FALSIM_SKIP:
		words = "test-end skip";
		break;
	case FALSIM_FAIL:
		break;
	}
	falsim_say(words, "%s", name);
}

/*
 * The coverage region. Its layout is in crates/falsim-vmm/src/coverage.rs,
 * which the monitor reads it with; these numbers must agree with it.
 */
#define FALSIM_COV_DEVICE "/dev/falsim-cov"
#define FALSIM_VM_COV_DEVICE "/falsim/cov"
#define FALSIM_COV_SIZE (4u << 20)
/* The header, the tables, the heap and the event log; the counter space follows. */
#define FALSIM_COV_CONTROL_LEN 0x30000u
#define FALSIM_COV_MAGIC 0x564f4346u /* "FCOV" */
#define FALSIM_COV_VERSION 4u
#define FALSIM_COV_BUGGIFY_ENABLED 8
#define FALSIM_COV_BUGGIFY_ACTIVATE_PPM 12
#define FALSIM_COV_BUGGIFY_FIRE_PPM 16
#define FALSIM_COV_BUGGIFY_SEED 24
#define FALSIM_COV_NAMES_USED 32
#define FALSIM_COV_SITES_FULL 36
#define FALSIM_COV_NAMES_FULL 40
#define FALSIM_COV_SANCOV_MODULES 44
#define FALSIM_COV_SANCOV_PARTIAL 48
#define FALSIM_COV_SANCOV_LOST 56
#define FALSIM_COV_COUNTERS_USED 64
#define FALSIM_COV_MODULES_FULL 68
#define FALSIM_COV_NOW_NS 72
#define FALSIM_COV_EVENTS_USED 80
#define FALSIM_COV_NODE_INCARNATION 116
#define FALSIM_COV_STATIC_SYMBOLS 120
#define FALSIM_COV_STATE_SLOTS 32u
#define FALSIM_COV_STATE_ACTIVE 128u
#define FALSIM_COV_STATE_SLOTS_OFFSET 160u
#define FALSIM_COV_MAX_POINT_PROBES 16u
#define FALSIM_COV_POINT_PROBES_COUNT 416u
#define FALSIM_COV_POINT_PROBES_OFFSET 424u
#define FALSIM_COV_POINT_SYM_BITMAP_OFFSET 552u
#define FALSIM_COV_EVENTS_OFFSET 0x18000u
#define FALSIM_COV_EVENT_SIZE 24u
#define FALSIM_COV_EVENTS 4096u
#define FALSIM_EV_HASH 0
#define FALSIM_EV_TIME 8
#define FALSIM_EV_BUCKET 16
#define FALSIM_EV_FLAGS 17
#define FALSIM_EV_FLAG_SYMBOL_ID 1u
#define FALSIM_COV_MODULES_OFFSET 0x800u
#define FALSIM_COV_MODULE_SIZE 32u
#define FALSIM_COV_MODULES 64u
#define FALSIM_MOD_KEY 0
#define FALSIM_MOD_OFFSET 8
#define FALSIM_MOD_LEN 12
#define FALSIM_MOD_STATE 16
#define FALSIM_MODULE_CLAIMING 0u
#define FALSIM_MODULE_READY 1u
#define FALSIM_MODULE_NO_ROOM 2u
#define FALSIM_COV_SYM_SITES_OFFSET 0x1000u
#define FALSIM_COV_SYM_SITES 1024u
#define FALSIM_COV_SITES_OFFSET 0x9000u
#define FALSIM_COV_SITE_SIZE 32u
#define FALSIM_COV_SITES 1024u
#define FALSIM_COV_NAMES_OFFSET 0x11000u
#define FALSIM_COV_NAMES_LEN 0x7000u
#define FALSIM_COV_COUNTERS_OFFSET FALSIM_COV_CONTROL_LEN
#define FALSIM_COV_COUNTERS_LEN (FALSIM_COV_SIZE - FALSIM_COV_CONTROL_LEN)
#define FALSIM_SITE_NAME_OFF 8
#define FALSIM_SITE_NAME_LEN 12
#define FALSIM_SITE_KIND 14
#define FALSIM_SITE_STATE 15
#define FALSIM_SITE_CALLS 16
#define FALSIM_SITE_HITS 24
#define FALSIM_KIND_PROBE 1u
#define FALSIM_KIND_BUGGIFY 2u
#define FALSIM_KIND_MAX 4u
#define FALSIM_MAX_HASH_SALT 0x4d41585f50524f42ull
#define FALSIM_SYMBOL_DRAW_SALT 0x53594d424f4c4944ull
#define FALSIM_STATE_UNDRAWN 0u
#define FALSIM_STATE_INACTIVE 1u
#define FALSIM_STATE_ACTIVE 2u
#define FALSIM_NO_NAME 0xffffffffu

struct falsim_symbol {
	uint32_t id;
	const char *name;
};

static inline uint64_t falsim_symbol_draw_key(uint32_t id)
{
	return ((uint64_t)id + 1ull) ^ FALSIM_SYMBOL_DRAW_SALT;
}

/* The region's control, mapped once per program; NULL outside Falsim. */
static inline unsigned char *falsim_cov(void)
{
	static unsigned char *region;
	static int state; /* 0 not tried, 1 trying, 2 done */
	int seen = __atomic_load_n(&state, __ATOMIC_ACQUIRE);

	if (seen == 2)
		return region;
	int expected = 0;

	if (!__atomic_compare_exchange_n(&state, &expected, 1, 0, __ATOMIC_ACQ_REL,
					 __ATOMIC_ACQUIRE)) {
		/* Another thread maps it; until then, count nothing. */
		return expected == 2 ? region : NULL;
	}
	unsigned char *mapped = NULL;
	int fd = falsim_open(FALSIM_COV_DEVICE, FALSIM_VM_COV_DEVICE, O_RDWR);

	if (fd >= 0) {
		void *p = mmap(NULL, FALSIM_COV_CONTROL_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
			       0);

		close(fd);
		if (p != MAP_FAILED) {
			uint32_t magic, version;

			memcpy(&magic, p, 4);
			memcpy(&version, (unsigned char *)p + 4, 4);
			if (magic == FALSIM_COV_MAGIC && version == FALSIM_COV_VERSION)
				mapped = p;
			else
				munmap(p, FALSIM_COV_CONTROL_LEN);
		}
	}
	region = mapped;
	__atomic_store_n(&state, 2, __ATOMIC_RELEASE);
	return mapped;
}

/* A site's name hash: 64-bit FNV-1a, with 0 moved to 1. */
static inline uint64_t falsim_hash(const char *name)
{
	uint64_t h = 0xcbf29ce484222325ull;

	for (; *name; name++) {
		h ^= (unsigned char)*name;
		h *= 0x100000001b3ull;
	}
	return h ? h : 1;
}

/* Domain-separated hash for a FALSIM_KIND_MAX site, matching the monitor. */
static inline uint64_t falsim_max_hash(const char *name)
{
	uint64_t h = falsim_hash(name) ^ FALSIM_MAX_HASH_SALT;

	return h ? h : 1;
}

/*
 * AFL's bucket of a hit count, one bit each: 1, 2, 3, 4-7, 8-15, 16-31,
 * 32-127 and 128 or more; 0 for none.
 */
static inline unsigned char falsim_bucket(uint64_t count)
{
	if (count == 0)
		return 0;
	if (count <= 3)
		return (unsigned char)(1u << (count - 1));
	if (count <= 7)
		return 1u << 3;
	if (count <= 15)
		return 1u << 4;
	if (count <= 31)
		return 1u << 5;
	if (count <= 127)
		return 1u << 6;
	return 1u << 7;
}

/* A BUGGIFY draw: splitmix64 of the seed, the site and the call. */
static inline uint64_t falsim_draw(uint64_t seed, uint64_t hash, uint64_t call)
{
	uint64_t z = seed ^ hash ^ (call * 0x9e3779b97f4a7c15ull);

	z += 0x9e3779b97f4a7c15ull;
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
	return z ^ (z >> 31);
}

static inline uint32_t *falsim_cov_u32(unsigned char *cov, unsigned off)
{
	return (uint32_t *)(void *)(cov + off);
}

static inline uint64_t *falsim_cov_u64(unsigned char *cov, unsigned off)
{
	return (uint64_t *)(void *)(cov + off);
}

/*
 * Appends `name` to the region's heap and points `entry` at it, or marks
 * it nameless when the heap is full.
 */
static inline void falsim_site_name(unsigned char *cov, unsigned char *entry, const char *name)
{
	size_t len = strlen(name);
	uint32_t off = FALSIM_NO_NAME;

	if (len > 0xffff)
		len = 0xffff;
	uint32_t at = __atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_NAMES_USED), (uint32_t)len,
					 __ATOMIC_RELAXED);

	if (at <= FALSIM_COV_NAMES_LEN && len <= FALSIM_COV_NAMES_LEN - at) {
		memcpy(cov + FALSIM_COV_NAMES_OFFSET + at, name, len);
		off = at;
	} else {
		__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_NAMES_FULL), 1, __ATOMIC_RELAXED);
	}
	uint16_t len16 = (uint16_t)len;

	memcpy(entry + FALSIM_SITE_NAME_LEN, &len16, 2);
	__atomic_store_n(falsim_cov_u32(entry, FALSIM_SITE_NAME_OFF), off, __ATOMIC_RELEASE);
}

/*
 * The table entry of the site named `name` of hash `hash`, made if it is
 * new and marked as of `kind`; NULL when the table is full.
 */
static inline unsigned char *falsim_site(unsigned char *cov, uint64_t hash, const char *name,
					 unsigned kind)
{
	unsigned start = (unsigned)(hash % FALSIM_COV_SITES);

	for (unsigned i = 0; i < FALSIM_COV_SITES; i++) {
		unsigned char *e = cov + FALSIM_COV_SITES_OFFSET +
				   ((start + i) % FALSIM_COV_SITES) * FALSIM_COV_SITE_SIZE;
		uint64_t *slot = falsim_cov_u64(e, 0);
		uint64_t h = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

		if (h == 0) {
			if (__atomic_compare_exchange_n(slot, &h, hash, 0, __ATOMIC_ACQ_REL,
							__ATOMIC_ACQUIRE))
				falsim_site_name(cov, e, name);
		}
		if (h == 0 || h == hash) {
			__atomic_fetch_or(e + FALSIM_SITE_KIND, (unsigned char)kind, __ATOMIC_RELAXED);
			return e;
		}
	}
	__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_SITES_FULL), 1, __ATOMIC_RELAXED);
	return NULL;
}

/*
 * The entry a call site caches in `*cached`, looked up on its first call.
 * The region itself stands for "no entry", so a full table is asked once.
 */
static inline unsigned char *falsim_site_cached(unsigned char *cov, unsigned char **cached,
						uint64_t hash, const char *name, unsigned kind)
{
	unsigned char *e = __atomic_load_n(cached, __ATOMIC_ACQUIRE);

	if (!e) {
		e = falsim_site(cov, hash, name, kind);
		if (!e)
			e = cov;
		__atomic_store_n(cached, e, __ATOMIC_RELEASE);
	}
	return e == cov ? NULL : e;
}

/*
 * Logs probe `hash` entering `bucket` at the time the monitor last wrote:
 * claims a slot, writes the time and the bucket, and the hash last, which
 * marks the slot filled. A full log takes nothing; its count says so.
 */
static inline void falsim_cov_event_flagged(unsigned char *cov, uint64_t key, unsigned char bucket,
					    unsigned char flags)
{
	uint32_t i = __atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_EVENTS_USED), 1,
					__ATOMIC_RELAXED);

	if (i >= FALSIM_COV_EVENTS)
		return;
	unsigned char *e = cov + FALSIM_COV_EVENTS_OFFSET + i * FALSIM_COV_EVENT_SIZE;

	__atomic_store_n(falsim_cov_u64(e, FALSIM_EV_TIME),
			 __atomic_load_n(falsim_cov_u64(cov, FALSIM_COV_NOW_NS), __ATOMIC_RELAXED),
			 __ATOMIC_RELAXED);
	__atomic_store_n(e + FALSIM_EV_BUCKET, bucket, __ATOMIC_RELAXED);
	__atomic_store_n(e + FALSIM_EV_FLAGS, flags, __ATOMIC_RELAXED);
	__atomic_store_n(falsim_cov_u64(e, FALSIM_EV_HASH), key, __ATOMIC_RELEASE);
}

static inline void falsim_cov_event(unsigned char *cov, uint64_t hash, unsigned char bucket)
{
	falsim_cov_event_flagged(cov, hash, bucket, 0u);
}

static inline int falsim_has_static_symbol(uint32_t id)
{
	unsigned char *cov = falsim_cov();

	if (!cov)
		return 0;
	return id < __atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_STATIC_SYMBOLS),
				    __ATOMIC_RELAXED);
}

static inline void falsim_maybe_symbol_point(unsigned char *cov, uint32_t id)
{
	if (id >= FALSIM_COV_SYM_SITES)
		return;
	uint64_t word = __atomic_load_n(
		falsim_cov_u64(cov, FALSIM_COV_POINT_SYM_BITMAP_OFFSET + (id >> 6) * 8u),
		__ATOMIC_RELAXED);

	if (word & (1ull << (id & 63u)))
		falsim_point();
}

static inline unsigned char *falsim_sym_site(unsigned char *cov, uint32_t id, const char *name,
					     unsigned kind)
{
	if (id >= FALSIM_COV_SYM_SITES) {
		__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_SITES_FULL), 1, __ATOMIC_RELAXED);
		return NULL;
	}
	unsigned char *e = cov + FALSIM_COV_SYM_SITES_OFFSET + id * FALSIM_COV_SITE_SIZE;
	uint32_t static_count =
		__atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_STATIC_SYMBOLS), __ATOMIC_RELAXED);

	if (id >= static_count && name && *name) {
		uint64_t expected = 0;

		if (__atomic_compare_exchange_n(falsim_cov_u64(e, 0), &expected, 1ull, 0,
						__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			falsim_site_name(cov, e, name);
	}
	__atomic_fetch_or(e + FALSIM_SITE_KIND, (unsigned char)kind, __ATOMIC_RELAXED);
	return e;
}

static inline void falsim_probe_id(struct falsim_symbol sym)
{
	unsigned char *cov = falsim_cov();

	if (!cov)
		return;
	falsim_maybe_symbol_point(cov, sym.id);
	unsigned char *e = falsim_sym_site(cov, sym.id, sym.name, FALSIM_KIND_PROBE);

	if (!e)
		return;
	uint64_t was = __atomic_fetch_add(falsim_cov_u64(e, FALSIM_SITE_HITS), 1, __ATOMIC_RELAXED);
	unsigned char bucket = falsim_bucket(was + 1);

	if (bucket != falsim_bucket(was))
		falsim_cov_event_flagged(cov, (uint64_t)sym.id + 1ull, bucket,
					 FALSIM_EV_FLAG_SYMBOL_ID);
}

static inline void falsim_probe_max_id(struct falsim_symbol sym, uint64_t value)
{
	unsigned char *cov = falsim_cov();

	if (!cov)
		return;
	unsigned char *e = falsim_sym_site(cov, sym.id, sym.name, FALSIM_KIND_MAX);

	if (!e)
		return;
	uint64_t now = __atomic_load_n(falsim_cov_u64(cov, FALSIM_COV_NOW_NS), __ATOMIC_RELAXED);
	uint64_t *hits = falsim_cov_u64(e, FALSIM_SITE_HITS);
	uint64_t *calls = falsim_cov_u64(e, FALSIM_SITE_CALLS);
	uint64_t cur = __atomic_load_n(hits, __ATOMIC_RELAXED);

	while (value > cur) {
		if (__atomic_compare_exchange_n(hits, &cur, value, 0, __ATOMIC_RELAXED,
						__ATOMIC_RELAXED)) {
			uint64_t ts = __atomic_load_n(calls, __ATOMIC_RELAXED);

			while (now > ts &&
			       !__atomic_compare_exchange_n(calls, &ts, now, 0, __ATOMIC_RELAXED,
							    __ATOMIC_RELAXED))
				;
			__atomic_store_n(e + FALSIM_SITE_STATE, 1u, __ATOMIC_RELEASE);
			return;
		}
	}
	if (cur == 0 && __atomic_load_n(e + FALSIM_SITE_STATE, __ATOMIC_ACQUIRE) == 0) {
		uint64_t ts = __atomic_load_n(calls, __ATOMIC_RELAXED);

		if (ts == 0)
			(void)__atomic_compare_exchange_n(calls, &ts, now, 0, __ATOMIC_RELAXED,
							  __ATOMIC_RELAXED);
		__atomic_store_n(e + FALSIM_SITE_STATE, 1u, __ATOMIC_RELEASE);
	}
}

static inline int falsim_buggify_id(struct falsim_symbol sym, long ppm)
{
	unsigned char *cov = falsim_cov();

	if (!cov || !__atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_ENABLED),
				     __ATOMIC_ACQUIRE))
		return 0;
	unsigned char *e = falsim_sym_site(cov, sym.id, sym.name, FALSIM_KIND_BUGGIFY);

	if (!e)
		return 0;
	uint64_t key = falsim_symbol_draw_key(sym.id);
	uint64_t seed = __atomic_load_n(falsim_cov_u64(cov, FALSIM_COV_BUGGIFY_SEED),
					__ATOMIC_RELAXED);
	unsigned char state = __atomic_load_n(e + FALSIM_SITE_STATE, __ATOMIC_ACQUIRE);

	if (state == FALSIM_STATE_UNDRAWN) {
		uint32_t activate = __atomic_load_n(
			falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_ACTIVATE_PPM), __ATOMIC_RELAXED);
		unsigned char drawn = falsim_draw(seed, key, 0) % 1000000 < activate ?
					      FALSIM_STATE_ACTIVE :
					      FALSIM_STATE_INACTIVE;

		if (__atomic_compare_exchange_n(e + FALSIM_SITE_STATE, &state, drawn, 0,
						__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			state = drawn;
	}
	if (state != FALSIM_STATE_ACTIVE)
		return 0;
	uint64_t call =
		__atomic_add_fetch(falsim_cov_u64(e, FALSIM_SITE_CALLS), 1, __ATOMIC_RELAXED);

	if (ppm < 0)
		ppm = (long)__atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_FIRE_PPM),
					    __ATOMIC_RELAXED);
	return falsim_draw(seed, key, call) % 1000000 < (uint64_t)ppm;
}

static inline const char *falsim_mark_symbol_token(struct falsim_symbol sym, char buf[16])
{
	if (falsim_has_static_symbol(sym.id)) {
		snprintf(buf, 16, "#%u", sym.id);
		return buf;
	}
	return sym.name;
}

static inline void falsim_maybe_probe_point(unsigned char *cov, uint64_t hash)
{
	uint32_t count =
		__atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_POINT_PROBES_COUNT), __ATOMIC_RELAXED);

	if (count == 0)
		return;
	if (count > FALSIM_COV_MAX_POINT_PROBES)
		count = FALSIM_COV_MAX_POINT_PROBES;
	for (uint32_t i = 0; i < count; i++) {
		uint64_t target = __atomic_load_n(
			falsim_cov_u64(cov, FALSIM_COV_POINT_PROBES_OFFSET + i * 8u),
			__ATOMIC_RELAXED);
		if (target == hash) {
			falsim_point();
			return;
		}
	}
}

/*
 * A probe hit: one more on its site's exact count, and an event when the
 * count enters a new bucket. Takes a synchronous schedule point only when
 * the host armed this probe hash in the coverage header.
 */
static inline void falsim_probe_at(unsigned char **cached, const char *name, uint64_t hash)
{
	unsigned char *cov = falsim_cov();

	if (!cov)
		return;
	falsim_maybe_probe_point(cov, hash);
	unsigned char *e = falsim_site_cached(cov, cached, hash, name, FALSIM_KIND_PROBE);

	if (!e)
		return;
	uint64_t was = __atomic_fetch_add(falsim_cov_u64(e, FALSIM_SITE_HITS), 1, __ATOMIC_RELAXED);
	unsigned char bucket = falsim_bucket(was + 1);

	if (bucket != falsim_bucket(was))
		falsim_cov_event(cov, hash, bucket);
}

/*
 * Records the maximum u64 value observed at a continuous progress probe,
 * stamping the virtual time when a new peak is reached. No exit.
 */
static inline void falsim_probe_max_at(unsigned char **cached, const char *name, uint64_t hash,
				       uint64_t value)
{
	unsigned char *cov = falsim_cov();

	if (!cov)
		return;
	unsigned char *e = falsim_site_cached(cov, cached, hash, name, FALSIM_KIND_MAX);

	if (!e)
		return;
	uint64_t now = __atomic_load_n(falsim_cov_u64(cov, FALSIM_COV_NOW_NS), __ATOMIC_RELAXED);
	uint64_t *hits = falsim_cov_u64(e, FALSIM_SITE_HITS);
	uint64_t *calls = falsim_cov_u64(e, FALSIM_SITE_CALLS);
	uint64_t cur = __atomic_load_n(hits, __ATOMIC_RELAXED);

	while (value > cur) {
		if (__atomic_compare_exchange_n(hits, &cur, value, 0, __ATOMIC_RELAXED,
						__ATOMIC_RELAXED)) {
			uint64_t ts = __atomic_load_n(calls, __ATOMIC_RELAXED);

			while (now > ts &&
			       !__atomic_compare_exchange_n(calls, &ts, now, 0, __ATOMIC_RELAXED,
							    __ATOMIC_RELAXED))
				;
			__atomic_store_n(e + FALSIM_SITE_STATE, 1u, __ATOMIC_RELEASE);
			return;
		}
	}
	if (cur == 0 && __atomic_load_n(e + FALSIM_SITE_STATE, __ATOMIC_ACQUIRE) == 0) {
		uint64_t ts = __atomic_load_n(calls, __ATOMIC_RELAXED);

		if (ts == 0)
			(void)__atomic_compare_exchange_n(calls, &ts, now, 0, __ATOMIC_RELAXED,
							  __ATOMIC_RELAXED);
		__atomic_store_n(e + FALSIM_SITE_STATE, 1u, __ATOMIC_RELEASE);
	}
}

/*
 * Whether the BUGGIFY site named `name` fires on this call: never unless
 * the host turned BUGGIFY on, and then only at a site active in this
 * branch, on `ppm` parts per million of its calls (the host's default
 * chance when `ppm` is negative).
 */
static inline int falsim_buggify_at(unsigned char **cached, const char *name, uint64_t hash,
				    long ppm)
{
	unsigned char *cov = falsim_cov();

	if (!cov || !__atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_ENABLED),
				     __ATOMIC_ACQUIRE))
		return 0;
	unsigned char *e = falsim_site_cached(cov, cached, hash, name, FALSIM_KIND_BUGGIFY);

	if (!e)
		return 0;
	uint64_t seed = __atomic_load_n(falsim_cov_u64(cov, FALSIM_COV_BUGGIFY_SEED),
					__ATOMIC_RELAXED);
	unsigned char state = __atomic_load_n(e + FALSIM_SITE_STATE, __ATOMIC_ACQUIRE);

	if (state == FALSIM_STATE_UNDRAWN) {
		uint32_t activate = __atomic_load_n(
			falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_ACTIVATE_PPM), __ATOMIC_RELAXED);
		unsigned char drawn = falsim_draw(seed, hash, 0) % 1000000 < activate ?
					      FALSIM_STATE_ACTIVE :
					      FALSIM_STATE_INACTIVE;

		if (__atomic_compare_exchange_n(e + FALSIM_SITE_STATE, &state, drawn, 0,
						__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			state = drawn;
	}
	if (state != FALSIM_STATE_ACTIVE)
		return 0;
	uint64_t call =
		__atomic_add_fetch(falsim_cov_u64(e, FALSIM_SITE_CALLS), 1, __ATOMIC_RELAXED);

	if (ppm < 0)
		ppm = (long)__atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_FIRE_PPM),
					    __ATOMIC_RELAXED);
	return falsim_draw(seed, hash, call) % 1000000 < (uint64_t)ppm;
}

/*
 * Returns this node's permanent replacement incarnation counter from
 * /dev/falsim-cov (0 outside Falsim, on initial boot, or after ordinary
 * crash-restarts; incremented by 1 on each ReplaceNode). No exit.
 */
static inline uint32_t falsim_node_incarnation(void)
{
	unsigned char *cov = falsim_cov();

	if (!cov)
		return 0;
	return __atomic_load_n(falsim_cov_u32(cov, FALSIM_COV_NODE_INCARNATION), __ATOMIC_RELAXED);
}

/*
 * Each site's kind and name, also kept in the binary's falsim_sites section
 * (NUL-terminated, after a byte of the kind), so a host can list every site
 * a program has, the ones no run reached included, from the binary alone.
 */
#if defined(__APPLE__)
/* Mach-O names a section by its segment as well. */
#define FALSIM_SITES_SECTION "__DATA,falsim_sites"
#else
#define FALSIM_SITES_SECTION "falsim_sites"
#endif
#define FALSIM_SITE_RECORD(kind, id)                                                   \
	__attribute__((section(FALSIM_SITES_SECTION), used, aligned(1))) static const char \
		falsim_site_record_[] = kind id

/* Counts a hit of the probe named `id`, a string literal. No exit. */
#define FALSIM_PROBE(id)                                                               \
	do {                                                                           \
		FALSIM_SITE_RECORD("\x01", id);                                        \
		static unsigned char *falsim_site_;                                    \
		falsim_probe_at(&falsim_site_, id, falsim_hash(id));                   \
	} while (0)

/*
 * Tags semantic state `slot` (0..FALSIM_COV_STATE_SLOTS) with `value` in the
 * coverage region header using plain atomic stores (zero VM exits).
 */
static inline void falsim_state_tag(unsigned slot, uint64_t value)
{
	if (slot >= FALSIM_COV_STATE_SLOTS)
		return;
	unsigned char *cov = falsim_cov();

	if (!cov)
		return;
	__atomic_store_n(falsim_cov_u64(cov, FALSIM_COV_STATE_SLOTS_OFFSET + slot * 8u), value,
			 __ATOMIC_RELEASE);
	__atomic_store_n(cov + FALSIM_COV_STATE_ACTIVE + slot, (unsigned char)1u, __ATOMIC_RELEASE);
}

/*
 * Clears semantic state `slot` (0..FALSIM_COV_STATE_SLOTS) by clearing only its
 * per-slot active byte (leaving the inactive payload untouched so concurrent
 * writers never publish an invented zero state). Zero VM exits.
 */
static inline void falsim_state_clear(unsigned slot)
{
	if (slot >= FALSIM_COV_STATE_SLOTS)
		return;
	unsigned char *cov = falsim_cov();

	if (!cov)
		return;
	__atomic_store_n(cov + FALSIM_COV_STATE_ACTIVE + slot, (unsigned char)0u, __ATOMIC_RELEASE);
}

#define FALSIM_STATE_TAG(slot, val) falsim_state_tag((unsigned)(slot), (uint64_t)(val))
#define FALSIM_STATE_CLEAR(slot) falsim_state_clear((unsigned)(slot))

/* Tracks the maximum u64 value reached at probe `id`, a string literal. No exit. */
#define FALSIM_PROBE_MAX(id, val)                                                      \
	do {                                                                           \
		FALSIM_SITE_RECORD("\x04", id);                                        \
		static unsigned char *falsim_site_;                                    \
		falsim_probe_max_at(&falsim_site_, id, falsim_max_hash(id),            \
				    (uint64_t)(val));                                  \
	} while (0)

/* Tracks the minimum u64 value reached at probe `id`, a string literal. No exit. */
#define FALSIM_PROBE_MIN(id, val) FALSIM_PROBE_MAX(id, UINT64_MAX - (uint64_t)(val))

/*
 * Whether the BUGGIFY site named `id`, a string literal, fires here, with
 * the host's default chance, or `p` of the calls (0 to 1). No exit.
 */
#define FALSIM_BUGGIFY_WITH_PROB(id, p)                                                \
	__extension__({                                                                \
		FALSIM_SITE_RECORD("\x02", id);                                        \
		static unsigned char *falsim_site_;                                    \
		falsim_buggify_at(&falsim_site_, id, falsim_hash(id),                  \
				  (long)((p) * 1000000.0 + 0.5));                      \
	})
#define FALSIM_BUGGIFY(id)                                                             \
	__extension__({                                                                \
		FALSIM_SITE_RECORD("\x02", id);                                        \
		static unsigned char *falsim_site_;                                    \
		falsim_buggify_at(&falsim_site_, id, falsim_hash(id), -1);             \
	})

#define FALSIM_PROBE_ID(sym) falsim_probe_id(sym)
#define FALSIM_PROBE_MAX_ID(sym, val) falsim_probe_max_id((sym), (uint64_t)(val))
#define FALSIM_PROBE_MIN_ID(sym, val) falsim_probe_max_id((sym), UINT64_MAX - (uint64_t)(val))
#define FALSIM_BUGGIFY_ID(sym) falsim_buggify_id((sym), -1)
#define FALSIM_BUGGIFY_ID_WITH_PROB(sym, p)                                            \
	falsim_buggify_id((sym), (long)((p) * 1000000.0 + 0.5))

static inline void falsim_say_id(const char *kind, const char *tok, const char *fmt, ...)
{
	int fd = falsim_fd();

	if (fd < 0)
		return;
	char line[FALSIM_LINE_MAX];
	int n = snprintf(line, sizeof line - 1, FALSIM_PREFIX "%s %s", kind, tok);

	if (n < 0)
		return;
	if (n > (int)sizeof line - 2)
		n = sizeof line - 2;

	if (fmt[0] != '\0' && n < (int)sizeof line - 3) {
		va_list ap;
		int start = n + 1;

		line[n] = ' ';
		va_start(ap, fmt);
		int m = vsnprintf(line + start, sizeof line - 1 - start, fmt, ap);
		va_end(ap);
		if (m > 0) {
			n = start + m;
			if (n > (int)sizeof line - 2)
				n = sizeof line - 2;
			for (char *c = line + start; c < line + n; c++) {
				if (*c == '\n')
					*c = ' ';
			}
		}
	}
	line[n++] = '\n';
	(void)!write(fd, line, n);
}

#define FALSIM_ALWAYS_ID(cond, sym, ...)                                               \
	do {                                                                           \
		static int falsim_sent_;                                               \
		char falsim_sym_buf_[16];                                              \
		if (cond) {                                                            \
			if (falsim_first(&falsim_sent_, FALSIM_SENT_PASS))             \
				falsim_say_id(                                         \
					"always pass",                                 \
					falsim_mark_symbol_token((sym),                \
								 falsim_sym_buf_),     \
					"");                                           \
		} else if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL)) {            \
			falsim_say_id("always fail",                                   \
				      falsim_mark_symbol_token((sym),                  \
							       falsim_sym_buf_),       \
				      "" __VA_ARGS__);                                 \
		}                                                                      \
	} while (0)

#define FALSIM_SOMETIMES_ID(cond, sym)                                                 \
	do {                                                                           \
		static int falsim_sent_;                                               \
		char falsim_sym_buf_[16];                                              \
		if (cond) {                                                            \
			if (falsim_first(&falsim_sent_, FALSIM_SENT_PASS))             \
				falsim_say_id(                                         \
					"sometimes hit",                               \
					falsim_mark_symbol_token((sym),                \
								 falsim_sym_buf_),     \
					"");                                           \
		} else if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL)) {            \
			falsim_say_id("sometimes miss",                                \
				      falsim_mark_symbol_token((sym),                  \
							       falsim_sym_buf_),       \
				      "");                                             \
		}                                                                      \
	} while (0)

#define FALSIM_UNREACHABLE_ID(sym, ...)                                                \
	do {                                                                           \
		static int falsim_sent_;                                               \
		char falsim_sym_buf_[16];                                              \
		if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL))                     \
			falsim_say_id("unreachable",                                   \
				      falsim_mark_symbol_token((sym),                  \
							       falsim_sym_buf_),       \
				      "" __VA_ARGS__);                                 \
	} while (0)

/*
 * First-class simulation objects (`falsim_probe`, `falsim_buggify`,
 * `falsim_assertion`) backed by transparent startup registration via
 * `POST http://falsim/symbols`.
 */
#define FALSIM_SYM_UNREGISTERED 0xffffffffu

struct falsim_sym_slot {
	const char *name;
	uint32_t id;
	struct falsim_sym_slot *next;
};

struct falsim_probe {
	struct falsim_sym_slot slot;
	unsigned char *cached;
};

struct falsim_buggify {
	struct falsim_sym_slot slot;
	unsigned char *cached;
	long default_ppm;
};

struct falsim_assertion {
	struct falsim_sym_slot slot;
	int sent;
};

static inline struct falsim_sym_slot **falsim_sym_head_(void)
{
	static struct falsim_sym_slot *head;

	return &head;
}

static inline void falsim_sym_enqueue_(struct falsim_sym_slot *slot)
{
	struct falsim_sym_slot **head = falsim_sym_head_();

	for (struct falsim_sym_slot *cur = *head; cur != NULL; cur = cur->next) {
		if (strcmp(cur->name, slot->name) == 0) {
			fprintf(stderr, "falsim: duplicate symbol '%s'\n", slot->name);
			abort();
		}
	}
	slot->next = *head;
	*head = slot;
}

#define FALSIM_DEFINE_PROBE(var, name_lit)                                             \
	FALSIM_SITE_RECORD("\x01", name_lit);                                          \
	static struct falsim_probe var = { { (name_lit), FALSIM_SYM_UNREGISTERED, NULL }, NULL }; \
	__attribute__((constructor)) static void falsim_init_##var##_(void)            \
	{                                                                              \
		falsim_sym_enqueue_(&(var).slot);                                      \
	}

#define FALSIM_DEFINE_BUGGIFY(var, name_lit)                                           \
	FALSIM_SITE_RECORD("\x02", name_lit);                                          \
	static struct falsim_buggify var = { { (name_lit), FALSIM_SYM_UNREGISTERED, NULL }, NULL, \
					     -1 };                                     \
	__attribute__((constructor)) static void falsim_init_##var##_(void)            \
	{                                                                              \
		falsim_sym_enqueue_(&(var).slot);                                      \
	}

#define FALSIM_DEFINE_BUGGIFY_WITH_PROB(var, name_lit, prob)                           \
	FALSIM_SITE_RECORD("\x02", name_lit);                                          \
	static struct falsim_buggify var = { { (name_lit), FALSIM_SYM_UNREGISTERED, NULL }, NULL, \
					     (long)((prob) * 1000000.0 + 0.5) };       \
	__attribute__((constructor)) static void falsim_init_##var##_(void)            \
	{                                                                              \
		falsim_sym_enqueue_(&(var).slot);                                      \
	}

#define FALSIM_DEFINE_ASSERTION(var, name_lit)                                         \
	static struct falsim_assertion var = { { (name_lit), FALSIM_SYM_UNREGISTERED, NULL }, 0 }; \
	__attribute__((constructor)) static void falsim_init_##var##_(void)            \
	{                                                                              \
		falsim_sym_enqueue_(&(var).slot);                                      \
	}

static inline int falsim_write_all_(int fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n <= 0)
			return -1;
		off += (size_t)n;
	}
	return 0;
}

/*
 * Registers all pending `FALSIM_DEFINE_*` objects in this translation unit
 * with `POST http://falsim/symbols` in one HTTP request and binds their
 * host-assigned canonical IDs atomically.
 *
 * Returns the number of symbols registered (>= 0), or -1 if `http://falsim`
 * is unreachable (in which case every object falls back transparently to its
 * string name).
 */
static inline int falsim_register_symbols(void)
{
	struct falsim_sym_slot *slots[FALSIM_COV_SYM_SITES];
	size_t count = 0;

	for (struct falsim_sym_slot *cur = *falsim_sym_head_(); cur != NULL; cur = cur->next) {
		if (__atomic_load_n(&cur->id, __ATOMIC_ACQUIRE) != FALSIM_SYM_UNREGISTERED)
			continue;
		if (count >= FALSIM_COV_SYM_SITES)
			break;
		slots[count++] = cur;
	}
	if (count == 0)
		return 0;

	/* Reverse so registration order matches source declaration order. */
	for (size_t i = 0; i < count / 2; i++) {
		struct falsim_sym_slot *tmp = slots[i];

		slots[i] = slots[count - 1 - i];
		slots[count - 1 - i] = tmp;
	}

	/* Stage JSON body: {"symbols":["...",...]} */
	size_t body_cap = 32;

	for (size_t i = 0; i < count; i++)
		body_cap += strlen(slots[i]->name) * 2 + 4;
	char *body = (char *)malloc(body_cap);

	if (!body)
		return -1;
	size_t body_len = 0;

	memcpy(body, "{\"symbols\":[", 12);
	body_len = 12;
	for (size_t i = 0; i < count; i++) {
		if (i > 0)
			body[body_len++] = ',';
		body[body_len++] = '"';
		for (const char *p = slots[i]->name; *p; p++) {
			if (*p == '"' || *p == '\\')
				body[body_len++] = '\\';
			body[body_len++] = *p;
		}
		body[body_len++] = '"';
	}
	body[body_len++] = ']';
	body[body_len++] = '}';
	body[body_len] = '\0';

	/* Resolve target IP:port (defaults to the simulated switch at 10.0.0.254:80). */
	const char *env_addr = getenv("FALSIM_CONTROL_ADDR");
	char ip_buf[64] = "10.0.0.254";
	int port = 80;

	if (env_addr && *env_addr) {
		const char *colon = strchr(env_addr, ':');

		if (colon && (size_t)(colon - env_addr) < sizeof(ip_buf)) {
			memcpy(ip_buf, env_addr, (size_t)(colon - env_addr));
			ip_buf[colon - env_addr] = '\0';
			port = atoi(colon + 1);
		} else if (strlen(env_addr) < sizeof(ip_buf)) {
			strcpy(ip_buf, env_addr);
		}
	}

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, ip_buf, &sa.sin_addr) != 1) {
		free(body);
		return -1;
	}

	int fd = socket(AF_INET, SOCK_STREAM, 0);

	if (fd < 0) {
		free(body);
		return -1;
	}
	struct timeval tv;

	tv.tv_sec = 2;
	tv.tv_usec = 0;
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		close(fd);
		free(body);
		return -1;
	}

	char hdr[256];
	int hdr_len = snprintf(hdr, sizeof(hdr),
			       "POST /symbols HTTP/1.1\r\n"
			       "Host: falsim\r\n"
			       "Content-Type: application/json\r\n"
			       "Content-Length: %zu\r\n"
			       "Connection: close\r\n\r\n",
			       body_len);

	if (hdr_len <= 0 || (size_t)hdr_len >= sizeof(hdr) ||
	    falsim_write_all_(fd, hdr, (size_t)hdr_len) != 0 ||
	    falsim_write_all_(fd, body, body_len) != 0) {
		close(fd);
		free(body);
		return -1;
	}
	free(body);

	char resp[16384];
	size_t resp_len = 0;

	while (resp_len + 1 < sizeof(resp)) {
		ssize_t n = read(fd, resp + resp_len, sizeof(resp) - 1 - resp_len);

		if (n <= 0)
			break;
		resp_len += (size_t)n;
	}
	close(fd);
	resp[resp_len] = '\0';

	if (strncmp(resp, "HTTP/1.1 200", 12) != 0 && strncmp(resp, "HTTP/1.0 200", 12) != 0)
		return -1;
	const char *ids_pos = strstr(resp, "\"ids\"");

	if (!ids_pos)
		return -1;
	const char *p = strchr(ids_pos, '[');

	if (!p)
		return -1;
	p++;

	uint32_t ids[FALSIM_COV_SYM_SITES];
	size_t parsed = 0;

	while (*p && parsed < count) {
		while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',')
			p++;
		if (*p < '0' || *p > '9')
			break;
		char *end = NULL;
		unsigned long v = strtoul(p, &end, 10);

		if (end == p || v >= FALSIM_COV_SYM_SITES)
			return -1;
		ids[parsed++] = (uint32_t)v;
		p = end;
	}
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	if (parsed != count || *p != ']')
		return -1;

	/* Stage-then-commit: bind every slot atomically once validated. */
	for (size_t i = 0; i < count; i++)
		__atomic_store_n(&slots[i]->id, ids[i], __ATOMIC_RELEASE);
	return (int)count;
}

/*
 * Lazily registers all pending `FALSIM_DEFINE_*` objects in this translation
 * unit in one batch `POST http://falsim/symbols` request before the first hit,
 * activation, or assertion. Outside Falsim, or when `http://falsim` is
 * unreachable, latches unavailable so subsequent calls fall back immediately.
 */
static inline void falsim_ensure_registered_(uint32_t *slot_id)
{
	if (__atomic_load_n(slot_id, __ATOMIC_ACQUIRE) != FALSIM_SYM_UNREGISTERED)
		return;
	if (!falsim_cov() && falsim_fd() < 0 && !getenv("FALSIM_CONTROL_ADDR"))
		return;

	/* 0 = idle, 1 = registering, 2 = unavailable */
	static int state;
	int cur = __atomic_load_n(&state, __ATOMIC_ACQUIRE);

	while (cur == 1) {
		cur = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
	}
	if (cur == 2 || __atomic_load_n(slot_id, __ATOMIC_ACQUIRE) != FALSIM_SYM_UNREGISTERED)
		return;
	int expected = 0;

	if (!__atomic_compare_exchange_n(&state, &expected, 1, 0, __ATOMIC_ACQ_REL,
					 __ATOMIC_ACQUIRE)) {
		while (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == 1)
			;
		return;
	}
	int rc = falsim_register_symbols();

	__atomic_store_n(&state, rc < 0 ? 2 : 0, __ATOMIC_RELEASE);
}

static inline void falsim_probe_hit(struct falsim_probe *p)
{
	falsim_ensure_registered_(&p->slot.id);
	uint32_t id = __atomic_load_n(&p->slot.id, __ATOMIC_ACQUIRE);

	if (id != FALSIM_SYM_UNREGISTERED) {
		struct falsim_symbol sym = { id, p->slot.name };

		falsim_probe_id(sym);
	} else {
		falsim_probe_at(&p->cached, p->slot.name, falsim_hash(p->slot.name));
	}
}

static inline void falsim_probe_max_val(struct falsim_probe *p, uint64_t value)
{
	falsim_ensure_registered_(&p->slot.id);
	uint32_t id = __atomic_load_n(&p->slot.id, __ATOMIC_ACQUIRE);

	if (id != FALSIM_SYM_UNREGISTERED) {
		struct falsim_symbol sym = { id, p->slot.name };

		falsim_probe_max_id(sym, value);
	} else {
		falsim_probe_max_at(&p->cached, p->slot.name, falsim_max_hash(p->slot.name), value);
	}
}

static inline void falsim_probe_min_val(struct falsim_probe *p, uint64_t value)
{
	falsim_probe_max_val(p, UINT64_MAX - value);
}

static inline int falsim_buggify_fire_ppm(struct falsim_buggify *b, long ppm)
{
	falsim_ensure_registered_(&b->slot.id);
	uint32_t id = __atomic_load_n(&b->slot.id, __ATOMIC_ACQUIRE);

	if (id != FALSIM_SYM_UNREGISTERED) {
		struct falsim_symbol sym = { id, b->slot.name };

		return falsim_buggify_id(sym, ppm);
	}
	return falsim_buggify_at(&b->cached, b->slot.name, falsim_hash(b->slot.name), ppm);
}

static inline int falsim_buggify_fire(struct falsim_buggify *b)
{
	return falsim_buggify_fire_ppm(b, b->default_ppm);
}

static inline int falsim_buggify_fire_prob(struct falsim_buggify *b, double p)
{
	return falsim_buggify_fire_ppm(b, (long)(p * 1000000.0 + 0.5));
}

static inline const char *falsim_assertion_token_(struct falsim_assertion *a, char buf[16])
{
	falsim_ensure_registered_(&a->slot.id);
	uint32_t id = __atomic_load_n(&a->slot.id, __ATOMIC_ACQUIRE);

	if (id != FALSIM_SYM_UNREGISTERED) {
		struct falsim_symbol sym = { id, a->slot.name };

		return falsim_mark_symbol_token(sym, buf);
	}
	return a->slot.name;
}

#define falsim_always(a, cond, ...)                                                    \
	do {                                                                           \
		struct falsim_assertion *falsim_a_ = (a);                              \
		char falsim_sym_buf_[16];                                              \
		if (cond) {                                                            \
			if (falsim_first(&falsim_a_->sent, FALSIM_SENT_PASS))          \
				falsim_say_id(                                         \
					"always pass",                                 \
					falsim_assertion_token_(falsim_a_,             \
								falsim_sym_buf_),      \
					"");                                           \
		} else if (falsim_first(&falsim_a_->sent, FALSIM_SENT_FAIL)) {         \
			falsim_say_id("always fail",                                   \
				      falsim_assertion_token_(falsim_a_,               \
							      falsim_sym_buf_),        \
				      "" __VA_ARGS__);                                 \
		}                                                                      \
	} while (0)

#define falsim_sometimes(a, cond)                                                      \
	do {                                                                           \
		struct falsim_assertion *falsim_a_ = (a);                              \
		char falsim_sym_buf_[16];                                              \
		if (cond) {                                                            \
			if (falsim_first(&falsim_a_->sent, FALSIM_SENT_PASS))          \
				falsim_say_id(                                         \
					"sometimes hit",                               \
					falsim_assertion_token_(falsim_a_,             \
								falsim_sym_buf_),      \
					"");                                           \
		} else if (falsim_first(&falsim_a_->sent, FALSIM_SENT_FAIL)) {         \
			falsim_say_id("sometimes miss",                                \
				      falsim_assertion_token_(falsim_a_,               \
							      falsim_sym_buf_),        \
				      "");                                             \
		}                                                                      \
	} while (0)

#define falsim_unreachable(a, ...)                                                     \
	do {                                                                           \
		struct falsim_assertion *falsim_a_ = (a);                              \
		char falsim_sym_buf_[16];                                              \
		if (falsim_first(&falsim_a_->sent, FALSIM_SENT_FAIL))                  \
			falsim_say_id("unreachable",                                   \
				      falsim_assertion_token_(falsim_a_,               \
							      falsim_sym_buf_),        \
				      "" __VA_ARGS__);                                 \
	} while (0)

#endif
