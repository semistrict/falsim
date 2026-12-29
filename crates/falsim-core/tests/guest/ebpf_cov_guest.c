/* SPDX-License-Identifier: MIT */
/*
 * Self-contained guest eBPF ELF+BTF loader and workload driver for testing
 * Falsim's eBPF JIT, BTF, fentry/raw_tp attachments, and /dev/falsim-cov
 * BPF kfuncs without requiring libbpf on the guest rootfs.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <pthread.h>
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

struct ebpf_cov_cfg {
	uint32_t target_pid;
	uint32_t fail_on_hit;
	uint32_t fail_buf_on_hit;
	uint32_t fail_long_id_mode;
	uint32_t point_on_hit;
	uint32_t clear_state_on_hit;
	uint32_t race_mode;
	uint32_t name_limit_mode;
	uint32_t sync_hits;
	uint32_t raw_tp_hits;
	uint32_t point_hits;
	int32_t point_ret;
	int32_t long_ok_ret;
	int32_t long_over_ret;
	int32_t long_max_over_ret;
	char name_256[256];
	char name_257[257];
	char pad[3];
};

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size)
{
	return (int)syscall(__NR_bpf, cmd, attr, size);
}

static unsigned char *read_whole_file(const char *path, size_t *out_len)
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

static size_t btf_type_extra_size(const struct btf_type *t)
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

static int32_t vmlinux_btf_find_func(const unsigned char *btf, size_t btf_len,
				     const char *name)
{
	if (btf_len < sizeof(struct btf_header))
		return -1;
	const struct btf_header *hdr = (const struct btf_header *)btf;
	if (hdr->magic != BTF_MAGIC || hdr->version != BTF_VERSION) {
		fprintf(stderr, "invalid vmlinux BTF header magic=%#x ver=%u\n",
			hdr->magic, hdr->version);
		return -1;
	}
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
		uint32_t kind = BTF_INFO_KIND(t->info);

		if (kind == BTF_KIND_FUNC && t->name_off < hdr->str_len) {
			const char *tname = strings + t->name_off;
			if (strcmp(tname, name) == 0)
				return id;
		}
		size_t step = sizeof(struct btf_type) + btf_type_extra_size(t);
		if (step > type_end - pos)
			break;
		pos += step;
		id++;
	}
	return -1;
}

struct sec_map {
	int shndx;
	int map_fd;
	int is_rodata;
	int is_data;
	uint32_t size;
};

static int create_sec_map(const unsigned char *data, uint32_t size, int is_rodata)
{
	union bpf_attr attr;
	uint32_t key = 0;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = size ? size : 1;
	attr.max_entries = 1;
	if (is_rodata)
		attr.map_flags = BPF_F_RDONLY_PROG;

	int fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
	if (fd < 0) {
		fprintf(stderr, "BPF_MAP_CREATE(size=%u ro=%d): %s\n",
			size, is_rodata, strerror(errno));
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

	if (is_rodata) {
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

static int load_prog_from_sec(const unsigned char *elf, const Elf64_Shdr *shdrs,
			      int shnum, const char *shstr, int prog_shndx,
			      const Elf64_Sym *syms, size_t nsyms,
			      const char *strtab, const struct sec_map *maps,
			      int nmaps, const unsigned char *vmlinux_btf,
			      size_t vmlinux_btf_len, enum bpf_prog_type ptype,
			      enum bpf_attach_type atype,
			      const char *attach_func)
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
				fprintf(stderr, "reloc out of range\n");
				free(insns);
				return -1;
			}
			const Elf64_Sym *sym = &syms[sym_idx];
			const char *sname = strtab + sym->st_name;

			if (rtype == R_BPF_64_64) {
				int mfd = find_map_fd(maps, nmaps, sym->st_shndx);
				if (mfd < 0) {
					fprintf(stderr, "missing map for sec %u (%s)\n",
						sym->st_shndx,
						shstr + shdrs[sym->st_shndx].sh_name);
					free(insns);
					return -1;
				}
				uint32_t off = (uint32_t)insns[idx].imm + (uint32_t)sym->st_value;
				insns[idx].src_reg = BPF_PSEUDO_MAP_VALUE;
				insns[idx].imm = mfd;
				insns[idx + 1].imm = (int32_t)off;
			} else if (rtype == R_BPF_64_32) {
				int32_t btf_id = vmlinux_btf_find_func(
					vmlinux_btf, vmlinux_btf_len, sname);
				if (btf_id < 0) {
					fprintf(stderr, "kfunc %s not found in vmlinux BTF\n",
						sname);
					free(insns);
					return -1;
				}
				insns[idx].src_reg = BPF_PSEUDO_KFUNC_CALL;
				insns[idx].imm = btf_id;
				insns[idx].off = 0;
			} else {
				fprintf(stderr, "unsupported BPF reloc type %u for %s\n",
					rtype, sname);
				free(insns);
				return -1;
			}
		}
	}

	int32_t attach_btf_id = 0;
	if (attach_func) {
		attach_btf_id = vmlinux_btf_find_func(vmlinux_btf, vmlinux_btf_len,
						      attach_func);
		if (attach_btf_id < 0) {
			fprintf(stderr, "attach func %s not found in vmlinux BTF\n",
				attach_func);
			free(insns);
			return -1;
		}
	}

	char *log_buf = calloc(1, 65536);
	union bpf_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.prog_type = ptype;
	attr.insn_cnt = (uint32_t)insn_cnt;
	attr.insns = (uint64_t)(uintptr_t)insns;
	attr.license = (uint64_t)(uintptr_t)"GPL";
	attr.expected_attach_type = atype;
	attr.attach_btf_id = (uint32_t)attach_btf_id;
	attr.log_level = 1;
	attr.log_size = 65536;
	attr.log_buf = (uint64_t)(uintptr_t)log_buf;

	int prog_fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
	if (prog_fd < 0) {
		fprintf(stderr, "BPF_PROG_LOAD(%s) failed: %s\n%s\n",
			shstr + sh->sh_name, strerror(errno), log_buf ? log_buf : "");
	}
	free(log_buf);
	free(insns);
	return prog_fd;
}

static volatile int race_stop;

static void *race_user_worker(void *arg)
{
	int iters = *(int *)arg;

	for (int i = 0; i < iters; i++) {
		FALSIM_PROBE("ebpf_shared_race");
		FALSIM_PROBE("user_race_only");
		FALSIM_STATE_TAG(1, (uint64_t)(i + 1));
	}
	__atomic_store_n(&race_stop, 1, __ATOMIC_RELEASE);
	return NULL;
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

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "basic";
	const char *obj_path = "/ebpf_cov.bpf.o";

	size_t btf_len = 0;
	unsigned char *vmlinux_btf =
		read_whole_file("/sys/kernel/btf/vmlinux", &btf_len);
	if (!vmlinux_btf)
		return 2;

	size_t elf_len = 0;
	unsigned char *elf = read_whole_file(obj_path, &elf_len);
	if (!elf)
		return 3;

	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
	const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(elf + eh->e_shoff);
	const char *shstr = (const char *)(elf + shdrs[eh->e_shstrndx].sh_offset);

	const Elf64_Sym *syms = NULL;
	size_t nsyms = 0;
	const char *strtab = NULL;
	int fentry_shndx = -1;
	int raw_tp_shndx = -1;

	for (int i = 0; i < eh->e_shnum; i++) {
		const char *name = shstr + shdrs[i].sh_name;
		if (shdrs[i].sh_type == SHT_SYMTAB) {
			syms = (const Elf64_Sym *)(elf + shdrs[i].sh_offset);
			nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
			strtab = (const char *)(elf + shdrs[shdrs[i].sh_link].sh_offset);
		} else if (strcmp(name, "fentry/ksys_sync") == 0) {
			fentry_shndx = i;
		} else if (strcmp(name, "raw_tp/sys_enter") == 0) {
			raw_tp_shndx = i;
		}
	}
	if (!syms || !strtab || fentry_shndx < 0 || raw_tp_shndx < 0) {
		fprintf(stderr, "missing ELF sections in %s\n", obj_path);
		return 4;
	}

	struct sec_map maps[16];
	int nmaps = 0;
	int data_map_fd = -1;
	uint32_t cfg_offset = 0;

	for (size_t s = 0; s < nsyms; s++) {
		if (strcmp(strtab + syms[s].st_name, "cfg") == 0) {
			cfg_offset = (uint32_t)syms[s].st_value;
			break;
		}
	}

	for (int i = 0; i < eh->e_shnum && nmaps < 16; i++) {
		const char *name = shstr + shdrs[i].sh_name;
		int is_ro = strncmp(name, ".rodata", 7) == 0;
		int is_data = strcmp(name, ".data") == 0;
		int is_bss = strcmp(name, ".bss") == 0;
		if (!is_ro && !is_data && !is_bss)
			continue;
		const unsigned char *sec_bytes =
			is_bss ? NULL : (elf + shdrs[i].sh_offset);
		int mfd = create_sec_map(sec_bytes, (uint32_t)shdrs[i].sh_size, is_ro);
		if (mfd < 0)
			return 5;
		maps[nmaps].shndx = i;
		maps[nmaps].map_fd = mfd;
		maps[nmaps].is_rodata = is_ro;
		maps[nmaps].is_data = is_data;
		maps[nmaps].size = (uint32_t)shdrs[i].sh_size;
		if (is_data)
			data_map_fd = mfd;
		nmaps++;
	}
	if (data_map_fd < 0) {
		fprintf(stderr, "no .data map found\n");
		return 6;
	}

	/* Configure BPF globals before attaching. */
	uint32_t data_size = 0;
	for (int i = 0; i < nmaps; i++) {
		if (maps[i].map_fd == data_map_fd)
			data_size = maps[i].size;
	}
	unsigned char *data_buf = calloc(1, data_size);
	struct ebpf_cov_cfg *cfg = (struct ebpf_cov_cfg *)(data_buf + cfg_offset);
	cfg->target_pid = (uint32_t)getpid();
	if (strcmp(mode, "fail") == 0)
		cfg->fail_on_hit = 2;
	else if (strcmp(mode, "fail_buf") == 0)
		cfg->fail_buf_on_hit = 1;
	else if (strcmp(mode, "fail_long_id") == 0)
		cfg->fail_long_id_mode = 1;
	else if (strcmp(mode, "point") == 0)
		cfg->point_on_hit = 1;
	else if (strcmp(mode, "clear_state") == 0)
		cfg->clear_state_on_hit = 3;
	else if (strcmp(mode, "concurrent_race") == 0)
		cfg->race_mode = 1;
	else if (strcmp(mode, "name_limit") == 0) {
		cfg->name_limit_mode = 1;
		memset(cfg->name_256, 'a', 255);
		cfg->name_256[255] = '1';
		memcpy(cfg->name_257, cfg->name_256, 256);
		cfg->name_257[256] = 'X';
	}

	union bpf_attr attr;
	uint32_t key = 0;
	memset(&attr, 0, sizeof(attr));
	attr.map_fd = (uint32_t)data_map_fd;
	attr.key = (uint64_t)(uintptr_t)&key;
	attr.value = (uint64_t)(uintptr_t)data_buf;
	attr.flags = BPF_ANY;
	if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0) {
		fprintf(stderr, "update .data cfg: %s\n", strerror(errno));
		return 7;
	}

	int fentry_fd = load_prog_from_sec(
		elf, shdrs, eh->e_shnum, shstr, fentry_shndx, syms, nsyms, strtab,
		maps, nmaps, vmlinux_btf, btf_len, BPF_PROG_TYPE_TRACING,
		BPF_TRACE_FENTRY, "ksys_sync");
	if (fentry_fd < 0)
		return 8;

	int raw_tp_fd = load_prog_from_sec(
		elf, shdrs, eh->e_shnum, shstr, raw_tp_shndx, syms, nsyms, strtab,
		maps, nmaps, vmlinux_btf, btf_len, BPF_PROG_TYPE_RAW_TRACEPOINT,
		0, NULL);
	if (raw_tp_fd < 0)
		return 9;

	/* Attach fentry/ksys_sync trampoline. */
	memset(&attr, 0, sizeof(attr));
	attr.raw_tracepoint.name = 0;
	attr.raw_tracepoint.prog_fd = (uint32_t)fentry_fd;
	int fentry_link = sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
	if (fentry_link < 0) {
		fprintf(stderr, "attach fentry/ksys_sync: %s\n", strerror(errno));
		return 10;
	}

	/* Attach raw_tp/sys_enter. */
	memset(&attr, 0, sizeof(attr));
	attr.raw_tracepoint.name = (uint64_t)(uintptr_t)"sys_enter";
	attr.raw_tracepoint.prog_fd = (uint32_t)raw_tp_fd;
	int raw_tp_link = sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
	if (raw_tp_link < 0) {
		fprintf(stderr, "attach raw_tp/sys_enter: %s\n", strerror(errno));
		return 11;
	}

	if (strcmp(mode, "warm_explore") == 0) {
		/*
		 * Recommended pattern: attach BPF programs once during warmup,
		 * before signaling setup_complete so the exploration root
		 * snapshot already carries JIT'd programs and trampolines.
		 */
		emit_setup_complete();
		usleep(20000);
		FALSIM_STATE_TAG(0, 77);
		for (int i = 0; i < 4; i++) {
			sync();
			usleep(10000);
		}
		FALSIM_PROBE("user_after_root");
	} else if (strcmp(mode, "concurrent_race") == 0) {
		pthread_t th;
		int user_iters = 50;

		if (pthread_create(&th, NULL, race_user_worker, &user_iters) != 0)
			return 12;
		for (int i = 0; i < 20; i++)
			sync();
		pthread_join(th, NULL);
	} else {
		FALSIM_STATE_TAG(0, 42);
		FALSIM_PROBE("user_probe_basic");
		for (int i = 0; i < 3; i++)
			sync();
	}

	int rc = 0;

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = (uint32_t)data_map_fd;
	attr.key = (uint64_t)(uintptr_t)&key;
	attr.value = (uint64_t)(uintptr_t)data_buf;
	if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) != 0) {
		fprintf(stderr, "BPF_MAP_LOOKUP_ELEM failed: %s\n", strerror(errno));
		rc = 22;
	} else {
		printf("ebpf_done mode=%s sync_hits=%u raw_tp_hits=%u point_hits=%u point_ret=%d long_ok=%d long_over=%d long_max_over=%d\n",
		       mode, cfg->sync_hits, cfg->raw_tp_hits, cfg->point_hits,
		       cfg->point_ret, cfg->long_ok_ret, cfg->long_over_ret,
		       cfg->long_max_over_ret);
		fflush(stdout);
		if (strcmp(mode, "point") == 0 &&
		    (cfg->point_hits != 3 || cfg->point_ret != 0)) {
			fprintf(stderr, "point mode check failed: hits=%u ret=%d\n",
				cfg->point_hits, cfg->point_ret);
			rc = 20;
		}
		if (strcmp(mode, "name_limit") == 0 &&
		    (cfg->long_ok_ret != 0 ||
		     cfg->long_over_ret != -ENAMETOOLONG ||
		     cfg->long_max_over_ret != -ENAMETOOLONG)) {
			fprintf(stderr, "name_limit check failed: ok=%d over=%d max_over=%d\n",
				cfg->long_ok_ret, cfg->long_over_ret,
				cfg->long_max_over_ret);
			rc = 21;
		}
	}

	if (rc == 0)
		FALSIM_PROBE("ebpf_guest_checks_ok");

	close(raw_tp_link);
	close(fentry_link);
	close(raw_tp_fd);
	close(fentry_fd);
	for (int i = 0; i < nmaps; i++)
		close(maps[i].map_fd);
	free(data_buf);
	free(elf);
	free(vmlinux_btf);
	return rc;
}
