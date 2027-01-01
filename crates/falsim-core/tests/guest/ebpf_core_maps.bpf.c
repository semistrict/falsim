/* SPDX-License-Identifier: MIT */
/*
 * Minimal clang CO-RE + BTF-defined `.maps` test object for `falsim-init`.
 * Deliberately places `f_inode` at offset 0 in local BTF so the hook only
 * reads a valid non-NULL `inode` pointer if `falsim-init` applies `.BTF.ext`
 * `core_relo` against `/sys/kernel/btf/vmlinux`!
 *
 * Compiled with:
 *   clang -O2 -g -target bpf -I sdk/c -c ebpf_core_maps.bpf.c -o ebpf_core_maps.bpf.o
 */
#include "falsim-bpf.h"

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_ANY 0

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
				   unsigned long long flags) = (void *)2;
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
				     const void *unsafe_ptr) = (void *)113;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, unsigned int);
	__type(value, unsigned long long);
} core_hits SEC(".maps");

/* Second global map in `.maps` (nonzero ELF symbol offset in unlinked Clang
 * output, exercising DATASEC VAR offset fixup). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, unsigned int);
	__type(value, unsigned long long);
} core_total SEC(".maps");

struct inode {
	void *i_sb;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

SEC("fentry/vfs_write")
int on_vfs_write(unsigned long long *ctx)
{
	struct file *f = (struct file *)ctx[0];
	struct inode *ino = 0;
	void *sb = 0;
	unsigned int tgid = (unsigned int)(bpf_get_current_pid_tgid() >> 32);
	unsigned long long *cur;
	unsigned long long next = 1;

	if (!f)
		return 0;

	if (bpf_probe_read_kernel(&ino, sizeof(ino),
				  __builtin_preserve_access_index(&f->f_inode)) != 0 ||
	    !ino)
		return 0;

	if (bpf_probe_read_kernel(&sb, sizeof(sb),
				  __builtin_preserve_access_index(&ino->i_sb)) != 0 ||
	    !sb)
		return 0;

	cur = bpf_map_lookup_elem(&core_hits, &tgid);
	if (cur)
		next = *cur + 1;
	bpf_map_update_elem(&core_hits, &tgid, &next, BPF_ANY);

	unsigned int zero = 0;
	unsigned long long *tot = bpf_map_lookup_elem(&core_total, &zero);
	unsigned long long total_next = 1;
	if (tot) {
		total_next = *tot + 1;
		*tot = total_next;
	}

	bpf_falsim_probe("core_btf_maps_write");
	bpf_falsim_probe_max("core_btf_maps_count", next);
	bpf_falsim_probe_max("core_btf_maps_total", total_next);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
