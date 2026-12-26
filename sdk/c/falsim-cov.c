/* SPDX-License-Identifier: MIT */
/*
 * Sanitizer coverage into Falsim's coverage region: link this file into a
 * program built with clang's (or rustc's) inline 8-bit edge counters, and
 * every edge the program takes counts in the region the exploring host
 * reads, with no change to the program's source and no exit per edge.
 *
 *	clang -fsanitize-coverage=inline-8bit-counters,pc-table \
 *	      -fno-sanitize-link-runtime -Wl,-T,falsim-cov.ld prog.c falsim-cov.c
 *
 * (-fno-sanitize-link-runtime keeps clang from linking its own sanitizer
 * runtime, whose callbacks this file replaces.)
 *
 * The compiler keeps one byte per edge in the binary's __sancov_cntrs
 * section and increments it inline. At start-up the program hands the
 * section to __sanitizer_cov_8bit_counters_init, and this claims the
 * section's module in the region's module table, under a key made of the
 * owning object's pathname, the section's length and its ASLR-invariant
 * offset inside that object (falling back to /proc/self/exe and section
 * ordinal for unbacked mappings), takes a run of the region's counter space
 * as long as the section, and maps that run over the section's pages, shared
 * and fixed, so the increments land in the region. Every edge has a counter
 * of its own, at its index in the section, and another process of the same
 * object finds the module and counts into the same run. Edges taken before
 * the mapping (in constructors that run first) are not counted. A module the
 * table or the counter space has no room for counts nothing, which the
 * region's header says.
 *
 * A mapping covers whole pages, so the counters must have their pages to
 * themselves: falsim-cov.ld page-aligns the section at both ends. Without it,
 * only the section's whole pages are mapped; the counters on its first and
 * last partial pages stay in the binary, and the region's header counts the
 * module as partial and the counters lost, which the host reports.
 *
 * The compiler's counters wrap from 255 to 0 rather than saturate, so a hot
 * edge's count, and the bucket the host files it in, is its hits modulo 256.
 * Built with -fsanitize-coverage=inline-bool-flag instead, each edge is a
 * flag set to 1, which never wraps but counts no hits; this file maps those
 * the same way (__sanitizer_cov_bool_flag_init).
 *
 * The pc-table (__sancov_pcs) stays in the binary: counter i's edge is at the
 * i-th address there, which is how a host names an edge offline.
 *
 * Outside Falsim there is no /dev/falsim-cov, and the counters stay the
 * binary's own.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "falsim.h"

#if defined(__clang__)
#define FALSIM_NO_COVERAGE __attribute__((no_sanitize("coverage")))
#else
#define FALSIM_NO_COVERAGE __attribute__((no_sanitize_coverage))
#endif

struct falsim_cov_prev_map {
	uint64_t start;
	uint64_t end;
	uint64_t offset;
	int valid;
	char path[4096];
};

FALSIM_NO_COVERAGE static int falsim_cov_parse_hex(const char **p, uint64_t *out)
{
	const char *s = *p;
	uint64_t v = 0;
	int digits = 0;

	for (;; s++) {
		unsigned char c = (unsigned char)*s;
		uint64_t d;

		if (c >= '0' && c <= '9')
			d = (uint64_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (uint64_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			d = (uint64_t)(c - 'A' + 10);
		else
			break;
		v = (v << 4) | d;
		digits = 1;
	}
	if (!digits)
		return 0;
	*p = s;
	*out = v;
	return 1;
}

FALSIM_NO_COVERAGE static int falsim_cov_skip_ws(const char **p)
{
	const char *s = *p;

	while (*s == ' ' || *s == '\t')
		s++;
	int moved = s != *p;

	*p = s;
	return moved;
}

FALSIM_NO_COVERAGE static int falsim_cov_skip_token(const char **p)
{
	const char *s = *p;

	while (*s && *s != ' ' && *s != '\t')
		s++;
	int moved = s != *p;

	*p = s;
	return moved;
}

/*
 * Parses one NUL-terminated `/proc/self/maps` line (without trailing CR/LF).
 * Returns 1 if `addr` resolved to a file-backed DSO (or its immediately
 * following anonymous `.bss` tail), -1 if `addr` matched a non-DSO mapping
 * (caller should fall back to `/proc/self/exe`), or 0 to continue scanning.
 */
FALSIM_NO_COVERAGE static int falsim_cov_parse_maps_line(const char *line, uint64_t addr,
							 struct falsim_cov_prev_map *prev,
							 char *out_path, size_t out_path_cap,
							 uint64_t *out_off)
{
	const char *p = line;
	uint64_t map_start = 0;
	uint64_t map_end = 0;
	uint64_t map_off = 0;

	if (!falsim_cov_parse_hex(&p, &map_start) || *p != '-') {
		prev->valid = 0;
		return 0;
	}
	p++;
	if (!falsim_cov_parse_hex(&p, &map_end) || !falsim_cov_skip_ws(&p) ||
	    !falsim_cov_skip_token(&p) || !falsim_cov_skip_ws(&p) ||
	    !falsim_cov_parse_hex(&p, &map_off) || !falsim_cov_skip_ws(&p) ||
	    !falsim_cov_skip_token(&p) || !falsim_cov_skip_ws(&p) ||
	    !falsim_cov_skip_token(&p)) {
		prev->valid = 0;
		return 0;
	}
	(void)falsim_cov_skip_ws(&p);
	const char *path = p;

	if (addr >= map_start && addr < map_end) {
		if (path[0] == '/') {
			size_t n = strlen(path);

			if (n < out_path_cap) {
				memcpy(out_path, path, n + 1);
				*out_off = map_off + (addr - map_start);
				return 1;
			}
			return -1;
		}
		if (path[0] == '\0' && prev->valid && map_start == prev->end) {
			size_t n = strlen(prev->path);

			if (n < out_path_cap) {
				memcpy(out_path, prev->path, n + 1);
				*out_off = prev->offset + (addr - prev->start);
				return 1;
			}
		}
		return -1;
	}

	if (path[0] == '/') {
		size_t n = strlen(path);

		if (n < sizeof prev->path) {
			memcpy(prev->path, path, n + 1);
			prev->start = map_start;
			prev->end = map_end;
			prev->offset = map_off;
			prev->valid = 1;
		} else {
			prev->valid = 0;
		}
	} else {
		prev->valid = 0;
	}
	return 0;
}

/*
 * Scans a `/proc/self/maps`-format file descriptor using fixed stack buffers
 * (no heap allocation, no stdio) to identify the owning DSO pathname and
 * ASLR-invariant object offset of `addr`.
 */
FALSIM_NO_COVERAGE static int falsim_cov_resolve_dso_fd(int fd, uint64_t addr, char *out_path,
							size_t out_path_cap, uint64_t *out_off)
{
	char buf[8192];
	struct falsim_cov_prev_map prev;
	size_t have = 0;
	int discard_line = 0;

	prev.start = 0;
	prev.end = 0;
	prev.offset = 0;
	prev.valid = 0;
	prev.path[0] = '\0';

	for (;;) {
		ssize_t r = read(fd, buf + have, sizeof buf - 1 - have);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		have += (size_t)r;
		size_t pos = 0;

		while (pos < have) {
			char *nl = (char *)memchr(buf + pos, '\n', have - pos);

			if (!nl) {
				if (r == 0) {
					if (!discard_line && pos < have) {
						size_t len = have - pos;

						if (len > 0 && buf[pos + len - 1] == '\r')
							len--;
						buf[pos + len] = '\0';
						return falsim_cov_parse_maps_line(
							       buf + pos, addr, &prev, out_path,
							       out_path_cap, out_off) == 1;
					}
					return 0;
				}
				break;
			}
			size_t nl_idx = (size_t)(nl - buf);

			if (discard_line) {
				discard_line = 0;
				prev.valid = 0;
			} else {
				size_t len = nl_idx - pos;

				if (len > 0 && buf[pos + len - 1] == '\r')
					len--;
				buf[pos + len] = '\0';
				int st = falsim_cov_parse_maps_line(buf + pos, addr, &prev,
								    out_path, out_path_cap,
								    out_off);
				if (st == 1)
					return 1;
				if (st < 0)
					return 0;
			}
			pos = nl_idx + 1;
		}
		if (r == 0)
			return 0;
		size_t rem = have - pos;

		if (rem == sizeof buf - 1) {
			discard_line = 1;
			prev.valid = 0;
			have = 0;
		} else {
			if (rem > 0 && pos > 0)
				memmove(buf, buf + pos, rem);
			have = rem;
		}
	}
}

/*
 * The key of a counter section starting at `start_addr` of `len` bytes:
 * resolves the owning DSO pathname and ASLR-invariant offset via
 * `/proc/self/maps` (including anonymous `.bss` tails of a `PT_LOAD` segment),
 * falling back to `/proc/self/exe` and registration ordinal `n`.
 */
FALSIM_NO_COVERAGE static uint64_t falsim_cov_module_key(uintptr_t start_addr, uint64_t len,
							 unsigned n)
{
	char path[4096];
	uint64_t obj_off = 0;
	int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
	int resolved = 0;

	if (fd >= 0) {
		resolved = falsim_cov_resolve_dso_fd(fd, (uint64_t)start_addr, path, sizeof path,
						     &obj_off);
		close(fd);
	}
	uint64_t key;

	if (resolved) {
		key = falsim_draw(falsim_hash(path), len, obj_off);
	} else {
		ssize_t got = readlink("/proc/self/exe", path, sizeof path - 1);

		path[got > 0 ? got : 0] = 0;
		key = falsim_draw(falsim_hash(path), len, n);
	}
	return key ? key : 1;
}

/*
 * Serializes module table claims across processes using a POSIX byte-range
 * lock on byte 1 of /dev/falsim-cov (distinct from byte 0 site locks). The
 * kernel releases the lock automatically if a claimant dies mid-claim.
 */
FALSIM_NO_COVERAGE static int falsim_cov_module_lock(int fd, short type)
{
	struct flock fl;

	memset(&fl, 0, sizeof fl);
	fl.l_type = type;
	fl.l_whence = SEEK_SET;
	fl.l_start = 1;
	fl.l_len = 1;
	int cmd = type == F_UNLCK ? F_SETLK : F_SETLKW;

	while (fcntl(fd, cmd, &fl) < 0) {
		if (errno != EINTR)
			return -1;
	}
	return 0;
}

FALSIM_NO_COVERAGE static void falsim_cov_finish_claim(unsigned char *cov, unsigned char *e,
						       uint32_t len)
{
	uint32_t off = __atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_COUNTERS_USED), len,
					  __ATOMIC_RELAXED);
	uint32_t state = FALSIM_MODULE_READY;

	if (off > FALSIM_COV_COUNTERS_LEN || len > FALSIM_COV_COUNTERS_LEN - off) {
		state = FALSIM_MODULE_NO_ROOM;
		__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_MODULES_FULL), 1,
				   __ATOMIC_RELAXED);
	}
	__atomic_store_n(falsim_cov_u32(e, FALSIM_MOD_OFFSET), off, __ATOMIC_RELAXED);
	__atomic_store_n(falsim_cov_u32(e, FALSIM_MOD_LEN), len, __ATOMIC_RELAXED);
	__atomic_store_n(falsim_cov_u32(e, FALSIM_MOD_STATE), state, __ATOMIC_RELEASE);
}

/*
 * The module entry of `key`, claimed, with a run of `len` counters taken,
 * if new; if a prior claimant died after writing `key` and before setting
 * READY/NO_ROOM, recovers the slot under the kernel-auto-released byte-1
 * lock without spinning. NULL when locking fails or the table is full.
 */
FALSIM_NO_COVERAGE static unsigned char *falsim_cov_module(unsigned char *cov, int fd, uint64_t key,
							   uint32_t len)
{
	static int local_lock;

	while (__atomic_exchange_n(&local_lock, 1, __ATOMIC_ACQUIRE))
		sched_yield();
	if (falsim_cov_module_lock(fd, F_WRLCK) < 0) {
		__atomic_store_n(&local_lock, 0, __ATOMIC_RELEASE);
		return NULL;
	}

	unsigned char *found = NULL;

	for (unsigned i = 0; i < FALSIM_COV_MODULES; i++) {
		unsigned char *e = cov + FALSIM_COV_MODULES_OFFSET + i * FALSIM_COV_MODULE_SIZE;
		uint64_t *slot = falsim_cov_u64(e, FALSIM_MOD_KEY);
		uint64_t have = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

		if (have == 0) {
			__atomic_store_n(slot, key, __ATOMIC_RELAXED);
			falsim_cov_finish_claim(cov, e, len);
			found = e;
			break;
		}
		if (have == key) {
			if (__atomic_load_n(falsim_cov_u32(e, FALSIM_MOD_STATE), __ATOMIC_ACQUIRE) ==
			    FALSIM_MODULE_CLAIMING)
				falsim_cov_finish_claim(cov, e, len);
			found = e;
			break;
		}
	}
	if (!found)
		__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_MODULES_FULL), 1,
				   __ATOMIC_RELAXED);
	(void)falsim_cov_module_lock(fd, F_UNLCK);
	__atomic_store_n(&local_lock, 0, __ATOMIC_RELEASE);
	return found;
}

/* Maps a run of the counter space over the bytes [start, stop) of a counter section. */
FALSIM_NO_COVERAGE static void falsim_cov_map_section(uint8_t *start, uint8_t *stop)
{
	/* The sections mapped already: a section's constructor may run more than once. */
	static uint8_t *mapped[FALSIM_COV_MODULES];
	static unsigned sections;

	if (start >= stop)
		return;
	for (unsigned i = 0; i < sections; i++)
		if (mapped[i] == start)
			return;
	unsigned char *cov = falsim_cov();

	if (!cov || sections == FALSIM_COV_MODULES)
		return;
	mapped[sections++] = start;
	__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_SANCOV_MODULES), 1, __ATOMIC_RELAXED);
	uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
	uintptr_t first = ((uintptr_t)start + page - 1) & ~(page - 1);
	uintptr_t last = (uintptr_t)stop & ~(page - 1);
	uint64_t lost = (uint64_t)(stop - start);

	if (first < last) {
		lost = (uint64_t)(first - (uintptr_t)start) + (uint64_t)((uintptr_t)stop - last);
		uint32_t len = (uint32_t)(last - first);
		int fd = falsim_open(FALSIM_COV_DEVICE, FALSIM_VM_COV_DEVICE, O_RDWR);
		unsigned char *e = fd >= 0 ? falsim_cov_module(
						     cov, fd,
						     falsim_cov_module_key((uintptr_t)start, len,
									   sections - 1),
						     len) :
					     NULL;
		uint32_t have = e ? __atomic_load_n(falsim_cov_u32(e, FALSIM_MOD_LEN), __ATOMIC_RELAXED)
				  : 0;

		/* A module with no room, or another program's of the same key and a
		 * different length, counts nothing. */
		if (!e || fd < 0 ||
		    __atomic_load_n(falsim_cov_u32(e, FALSIM_MOD_STATE), __ATOMIC_ACQUIRE) !=
			    FALSIM_MODULE_READY ||
		    have != len ||
		    mmap((void *)first, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd,
			 FALSIM_COV_COUNTERS_OFFSET +
				 __atomic_load_n(falsim_cov_u32(e, FALSIM_MOD_OFFSET),
						 __ATOMIC_RELAXED)) == MAP_FAILED)
			lost = (uint64_t)(stop - start);
		if (fd >= 0)
			close(fd);
	}
	if (lost) {
		__atomic_fetch_add(falsim_cov_u32(cov, FALSIM_COV_SANCOV_PARTIAL), 1,
				   __ATOMIC_RELAXED);
		__atomic_fetch_add(falsim_cov_u64(cov, FALSIM_COV_SANCOV_LOST), lost,
				   __ATOMIC_RELAXED);
	}
}

FALSIM_NO_COVERAGE void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop)
{
	falsim_cov_map_section(start, stop);
}

FALSIM_NO_COVERAGE void __sanitizer_cov_bool_flag_init(_Bool *start, _Bool *stop)
{
	falsim_cov_map_section((uint8_t *)start, (uint8_t *)stop);
}

/* The pc-table stays in the binary, for naming edges offline. */
FALSIM_NO_COVERAGE void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end)
{
	(void)beg;
	(void)end;
}
