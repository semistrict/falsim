/* SPDX-License-Identifier: MIT */
/*
 * Guest storage service and zero-dependency eBPF ELF+BTF loader for the
 * `ebpf_direct_io` example.
 *
 * Lifecycle (recommended Falsim eBPF warmup pattern):
 *   1. Load `/direct_io_guard.bpf.o`, resolve its kfunc and `fentry` BTF IDs
 *      against `/sys/kernel/btf/vmlinux`, and attach both `fentry` trampolines
 *      once during warmup.
 *   2. Emit `setup_complete` on `/dev/falsim` so `falsim cluster explore
 *      --warm-until-signal setup_complete` takes the root snapshot with the
 *      JIT-compiled BPF programs already attached (zero BPF reload cost per
 *      rewound branch).
 *   3. Arm the BPF guard and write aligned 4 KiB blocks to `/data/store.bin`
 *      using `O_DIRECT` + `fsync()`.
 *   4. Depending on the mode:
 *        - `bug`: on round 3, a maintenance helper forgets `O_DIRECT` and
 *          performs a buffered write, which `on_generic_perform_write` catches
 *          via `bpf_falsim_fail_buf`.
 *        - `buggify`: uses `FALSIM_BUGGIFY_WITH_PROB("buffered_fallback", 0.35)`
 *          so guided exploration finds a branch that trips the kernel invariant.
 *        - `fix`: every open uses `O_DIRECT`, so zero buffered writes occur.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "falsim.h"

#ifndef BPF_PSEUDO_MAP_VALUE
#define BPF_PSEUDO_MAP_VALUE 2
#endif
#ifndef BPF_PSEUDO_KFUNC_CALL
#define BPF_PSEUDO_KFUNC_CALL 2
#endif
#ifndef R_BPF_64_64
#define R_BPF_64_64 1
#endif
#ifndef R_BPF_64_32
#define R_BPF_64_32 10
#endif

#define BLOCK_SIZE 4096u
#define STORE_PATH "/data/store.bin"
#define BPF_OBJ_PATH "/direct_io_guard.bpf.o"

struct direct_io_guard_cfg {
	uint32_t target_pid;
	uint32_t armed;
	uint32_t fsync_hits;
	uint32_t buffered_write_hits;
};

struct sec_map {
	int shndx;
	int map_fd;
	uint32_t size;
};

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size)
{
	return (int)syscall(__NR_bpf, cmd, attr, size);
}

static unsigned char *read_file(const char *path, size_t *out_len)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return NULL;
	}
	size_t cap = 65536;
	size_t len = 0;
	unsigned char *buf = malloc(cap);
	if (!buf) {
		close(fd);
		return NULL;
	}
	for (;;) {
		if (len == cap) {
			cap *= 2;
			unsigned char *nbuf = realloc(buf, cap);
			if (!nbuf) {
				free(buf);
				close(fd);
				return NULL;
			}
			buf = nbuf;
		}
		ssize_t n = read(fd, buf + len, cap - len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "read %s: %s\n", path, strerror(errno));
			free(buf);
			close(fd);
			return NULL;
		}
		if (n == 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	*out_len = len;
	return buf;
}

static size_t btf_extra_size(const struct btf_type *t)
{
	uint32_t kind = BTF_INFO_KIND(t->info);
	uint32_t vlen = BTF_INFO_VLEN(t->info);

	switch (kind) {
	case BTF_KIND_INT:
		return sizeof(uint32_t);
	case BTF_KIND_ARRAY:
		return sizeof(struct btf_array);
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
		return vlen * sizeof(struct btf_member);
	case BTF_KIND_ENUM:
		return vlen * sizeof(struct btf_enum);
	case BTF_KIND_FUNC_PROTO:
		return vlen * sizeof(struct btf_param);
	case BTF_KIND_VAR:
		return sizeof(struct btf_var);
	case BTF_KIND_DATASEC:
		return vlen * sizeof(struct btf_var_secinfo);
	case BTF_KIND_DECL_TAG:
		return sizeof(struct btf_decl_tag);
	case BTF_KIND_ENUM64:
		return vlen * sizeof(struct btf_enum64);
	default:
		return 0;
	}
}

static int32_t btf_find_func(const unsigned char *btf, size_t btf_len,
			     const char *name)
{
	if (btf_len < sizeof(struct btf_header))
		return -1;
	const struct btf_header *hdr = (const struct btf_header *)btf;
	if (hdr->magic != BTF_MAGIC || hdr->version != BTF_VERSION)
		return -1;

	size_t type_start = (size_t)hdr->hdr_len + hdr->type_off;
	size_t type_end = type_start + hdr->type_len;
	size_t str_start = (size_t)hdr->hdr_len + hdr->str_off;
	size_t str_end = str_start + hdr->str_len;
	if (type_end > btf_len || str_end > btf_len)
		return -1;

	const char *strings = (const char *)(btf + str_start);
	size_t pos = type_start;
	int32_t id = 1;

	while (pos + sizeof(struct btf_type) <= type_end) {
		const struct btf_type *t = (const struct btf_type *)(btf + pos);
		if (BTF_INFO_KIND(t->info) == BTF_KIND_FUNC &&
		    t->name_off < hdr->str_len &&
		    strcmp(strings + t->name_off, name) == 0)
			return id;
		size_t step = sizeof(struct btf_type) + btf_extra_size(t);
		if (step > type_end - pos)
			break;
		pos += step;
		id++;
	}
	return -1;
}

static int create_sec_map(const unsigned char *data, uint32_t size, int is_ro)
{
	union bpf_attr attr;
	uint32_t key = 0;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = size ? size : 1;
	attr.max_entries = 1;
	if (is_ro)
		attr.map_flags = BPF_F_RDONLY_PROG;

	int fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
	if (fd < 0) {
		fprintf(stderr, "BPF_MAP_CREATE: %s\n", strerror(errno));
		return -1;
	}

	unsigned char *init = calloc(1, size ? size : 1);
	if (!init) {
		close(fd);
		return -1;
	}
	if (data && size)
		memcpy(init, data, size);

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = (uint32_t)fd;
	attr.key = (uint64_t)(uintptr_t)&key;
	attr.value = (uint64_t)(uintptr_t)init;
	attr.flags = BPF_ANY;
	if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0) {
		fprintf(stderr, "BPF_MAP_UPDATE_ELEM: %s\n", strerror(errno));
		free(init);
		close(fd);
		return -1;
	}
	free(init);

	if (is_ro) {
		memset(&attr, 0, sizeof(attr));
		attr.map_fd = (uint32_t)fd;
		if (sys_bpf(BPF_MAP_FREEZE, &attr, sizeof(attr)) < 0) {
			fprintf(stderr, "BPF_MAP_FREEZE: %s\n", strerror(errno));
			close(fd);
			return -1;
		}
	}
	return fd;
}

static int find_map_fd(const struct sec_map *maps, int nmaps, int shndx)
{
	for (int i = 0; i < nmaps; i++) {
		if (maps[i].shndx == shndx)
			return maps[i].map_fd;
	}
	return -1;
}

static int load_and_attach_fentry(const unsigned char *elf,
				  const Elf64_Shdr *shdrs, int shnum,
				  const char *shstr, int prog_shndx,
				  const Elf64_Sym *syms, size_t nsyms,
				  const char *strtab,
				  const struct sec_map *maps, int nmaps,
				  const unsigned char *btf, size_t btf_len,
				  const char *attach_func, int *out_prog_fd)
{
	const Elf64_Shdr *sh = &shdrs[prog_shndx];
	size_t insn_cnt = sh->sh_size / sizeof(struct bpf_insn);
	struct bpf_insn *insns = malloc(sh->sh_size);
	if (!insns)
		return -1;
	memcpy(insns, elf + sh->sh_offset, sh->sh_size);

	for (int i = 0; i < shnum; i++) {
		if (shdrs[i].sh_type != SHT_REL || (int)shdrs[i].sh_info != prog_shndx)
			continue;
		const Elf64_Rel *rels = (const Elf64_Rel *)(elf + shdrs[i].sh_offset);
		size_t nrels = shdrs[i].sh_size / sizeof(Elf64_Rel);

		for (size_t r = 0; r < nrels; r++) {
			uint32_t sym_idx = (uint32_t)ELF64_R_SYM(rels[r].r_info);
			uint32_t rtype = (uint32_t)ELF64_R_TYPE(rels[r].r_info);
			size_t idx = rels[r].r_offset / sizeof(struct bpf_insn);
			if (sym_idx >= nsyms || idx >= insn_cnt) {
				free(insns);
				return -1;
			}
			const Elf64_Sym *sym = &syms[sym_idx];
			const char *sname = strtab + sym->st_name;

			if (rtype == R_BPF_64_64) {
				int mfd = find_map_fd(maps, nmaps, sym->st_shndx);
				if (mfd < 0) {
					fprintf(stderr, "missing map for %s\n", sname);
					free(insns);
					return -1;
				}
				uint32_t off = (uint32_t)insns[idx].imm +
					       (uint32_t)sym->st_value;
				insns[idx].src_reg = BPF_PSEUDO_MAP_VALUE;
				insns[idx].imm = mfd;
				insns[idx + 1].imm = (int32_t)off;
			} else if (rtype == R_BPF_64_32) {
				int32_t kfunc_id = btf_find_func(btf, btf_len, sname);
				if (kfunc_id < 0) {
					fprintf(stderr, "kfunc %s missing from vmlinux BTF\n",
						sname);
					free(insns);
					return -1;
				}
				insns[idx].src_reg = BPF_PSEUDO_KFUNC_CALL;
				insns[idx].imm = kfunc_id;
				insns[idx].off = 0;
			} else {
				fprintf(stderr, "unsupported reloc %u\n", rtype);
				free(insns);
				return -1;
			}
		}
	}

	int32_t attach_id = btf_find_func(btf, btf_len, attach_func);
	if (attach_id < 0) {
		fprintf(stderr, "kernel function %s missing from vmlinux BTF\n",
			attach_func);
		free(insns);
		return -1;
	}

	char *log_buf = calloc(1, 65536);
	union bpf_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.prog_type = BPF_PROG_TYPE_TRACING;
	attr.expected_attach_type = BPF_TRACE_FENTRY;
	attr.attach_btf_id = (uint32_t)attach_id;
	attr.insn_cnt = (uint32_t)insn_cnt;
	attr.insns = (uint64_t)(uintptr_t)insns;
	attr.license = (uint64_t)(uintptr_t)"GPL";
	attr.log_level = 1;
	attr.log_size = 65536;
	attr.log_buf = (uint64_t)(uintptr_t)log_buf;

	int prog_fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
	if (prog_fd < 0) {
		fprintf(stderr, "BPF_PROG_LOAD(%s): %s\n%s\n",
			shstr + sh->sh_name, strerror(errno),
			log_buf ? log_buf : "");
		free(log_buf);
		free(insns);
		return -1;
	}
	free(log_buf);
	free(insns);

	memset(&attr, 0, sizeof(attr));
	attr.raw_tracepoint.prog_fd = (uint32_t)prog_fd;
	int link_fd = sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
	if (link_fd < 0) {
		fprintf(stderr, "attach fentry/%s: %s\n",
			attach_func, strerror(errno));
		close(prog_fd);
		return -1;
	}
	*out_prog_fd = prog_fd;
	return link_fd;
}

static void emit_setup_complete(void)
{
	int fd = open("/dev/falsim", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd >= 0) {
		const char *msg =
			"{\"antithesis_setup\":{\"status\":\"complete\"}}\n";
		(void)!write(fd, msg, strlen(msg));
		close(fd);
	}
}

static int write_block(const char *path, off_t off, const void *buf,
		       int use_direct)
{
	int flags = O_RDWR | O_CREAT | (use_direct ? O_DIRECT : 0);
	int fd = open(path, flags, 0644);
	if (fd < 0) {
		fprintf(stderr, "open %s (direct=%d): %s\n",
			path, use_direct, strerror(errno));
		return -1;
	}
	ssize_t n = pwrite(fd, buf, BLOCK_SIZE, off);
	if (n != (ssize_t)BLOCK_SIZE) {
		fprintf(stderr, "pwrite %s (direct=%d): %s\n",
			path, use_direct, strerror(errno));
		close(fd);
		return -1;
	}
	if (fsync(fd) != 0) {
		fprintf(stderr, "fsync %s: %s\n", path, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "bug";
	int rounds = argc > 2 ? atoi(argv[2]) : 5;
	if (rounds < 1)
		rounds = 5;

	size_t btf_len = 0;
	unsigned char *btf = read_file("/sys/kernel/btf/vmlinux", &btf_len);
	if (!btf)
		return 2;

	size_t elf_len = 0;
	unsigned char *elf = read_file(BPF_OBJ_PATH, &elf_len);
	if (!elf)
		return 3;

	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
	const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(elf + eh->e_shoff);
	const char *shstr = (const char *)(elf + shdrs[eh->e_shstrndx].sh_offset);

	const Elf64_Sym *syms = NULL;
	size_t nsyms = 0;
	const char *strtab = NULL;
	int fsync_shndx = -1;
	int write_shndx = -1;

	for (int i = 0; i < eh->e_shnum; i++) {
		const char *name = shstr + shdrs[i].sh_name;
		if (shdrs[i].sh_type == SHT_SYMTAB) {
			syms = (const Elf64_Sym *)(elf + shdrs[i].sh_offset);
			nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
			strtab = (const char *)(elf + shdrs[shdrs[i].sh_link].sh_offset);
		} else if (strcmp(name, "fentry/ext4_sync_file") == 0) {
			fsync_shndx = i;
		} else if (strcmp(name, "fentry/generic_perform_write") == 0) {
			write_shndx = i;
		}
	}
	if (!syms || !strtab || fsync_shndx < 0 || write_shndx < 0) {
		fprintf(stderr, "missing expected sections in %s\n", BPF_OBJ_PATH);
		return 4;
	}

	uint32_t cfg_offset = 0;
	for (size_t s = 0; s < nsyms; s++) {
		if (strcmp(strtab + syms[s].st_name, "cfg") == 0) {
			cfg_offset = (uint32_t)syms[s].st_value;
			break;
		}
	}

	struct sec_map maps[16];
	int nmaps = 0;
	int data_fd = -1;
	uint32_t data_size = 0;

	for (int i = 0; i < eh->e_shnum && nmaps < 16; i++) {
		const char *name = shstr + shdrs[i].sh_name;
		int is_ro = strncmp(name, ".rodata", 7) == 0;
		int is_data = strcmp(name, ".data") == 0;
		int is_bss = strcmp(name, ".bss") == 0;
		if (!is_ro && !is_data && !is_bss)
			continue;
		const unsigned char *bytes =
			is_bss ? NULL : (elf + shdrs[i].sh_offset);
		int mfd = create_sec_map(bytes, (uint32_t)shdrs[i].sh_size, is_ro);
		if (mfd < 0)
			return 5;
		maps[nmaps].shndx = i;
		maps[nmaps].map_fd = mfd;
		maps[nmaps].size = (uint32_t)shdrs[i].sh_size;
		if (is_data) {
			data_fd = mfd;
			data_size = (uint32_t)shdrs[i].sh_size;
		}
		nmaps++;
	}
	if (data_fd < 0) {
		fprintf(stderr, "missing .data map\n");
		return 6;
	}

	unsigned char *data_buf = calloc(1, data_size);
	struct direct_io_guard_cfg *cfg =
		(struct direct_io_guard_cfg *)(data_buf + cfg_offset);
	cfg->target_pid = (uint32_t)getpid();
	cfg->armed = 0;

	union bpf_attr attr;
	uint32_t key = 0;
	memset(&attr, 0, sizeof(attr));
	attr.map_fd = (uint32_t)data_fd;
	attr.key = (uint64_t)(uintptr_t)&key;
	attr.value = (uint64_t)(uintptr_t)data_buf;
	attr.flags = BPF_ANY;
	if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0) {
		fprintf(stderr, "init .data map: %s\n", strerror(errno));
		return 7;
	}

	int fsync_prog = -1, write_prog = -1;
	int fsync_link = load_and_attach_fentry(
		elf, shdrs, eh->e_shnum, shstr, fsync_shndx, syms, nsyms, strtab,
		maps, nmaps, btf, btf_len, "ext4_sync_file", &fsync_prog);
	if (fsync_link < 0)
		return 8;

	int write_link = load_and_attach_fentry(
		elf, shdrs, eh->e_shnum, shstr, write_shndx, syms, nsyms, strtab,
		maps, nmaps, btf, btf_len, "generic_perform_write", &write_prog);
	if (write_link < 0)
		return 9;

	/*
	 * Signal warmup completion AFTER attaching both JIT-compiled BPF
	 * programs so `falsim cluster explore --warm-until-signal setup_complete`
	 * snapshots the VM with the probes already armed in the kernel.
	 */
	emit_setup_complete();
	usleep(10000);

	/* Arm the kernel guard right before starting storage I/O. */
	cfg->armed = 1;
	if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0) {
		fprintf(stderr, "arm guard: %s\n", strerror(errno));
		return 10;
	}

	void *block = NULL;
	if (posix_memalign(&block, BLOCK_SIZE, BLOCK_SIZE) != 0)
		return 11;

	for (int r = 1; r <= rounds; r++) {
		int use_direct = 1;
		if (strcmp(mode, "bug") == 0 && r == 3)
			use_direct = 0;
		else if (strcmp(mode, "buggify") == 0 &&
			 FALSIM_BUGGIFY_WITH_PROB("buffered_fallback", 0.35))
			use_direct = 0;

		memset(block, (int)(0x30 + r), BLOCK_SIZE);
		FALSIM_STATE_TAG(0, (uint64_t)r);
		FALSIM_PROBE("storage_round");

		if (write_block(STORE_PATH, (off_t)(r - 1) * BLOCK_SIZE,
				block, use_direct) != 0)
			return 12;
		usleep(5000);
	}

	FALSIM_PROBE("storage_done");

	free(block);
	close(write_link);
	close(fsync_link);
	close(write_prog);
	close(fsync_prog);
	for (int i = 0; i < nmaps; i++)
		close(maps[i].map_fd);
	free(data_buf);
	free(elf);
	free(btf);
	return 0;
}
