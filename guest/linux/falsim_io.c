// SPDX-License-Identifier: GPL-2.0
/* Per-boot deterministic faults at Linux syscall entry. Rule state lives
 * in guest RAM so checkpoint and rewind also restore occurrence counters.
 */
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/init.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/falsim_sdk.h>

struct io_rule {
	char op[16], comm[TASK_COMM_LEN], path[256];
	u32 nth, ppm;
	u64 seen;
	int result;
};

#define RULE_LIMIT 32
static DEFINE_MUTEX(rule_lock);
static struct io_rule rules[RULE_LIMIT];
static unsigned int nr_rules;

static int parse_rule(char *line, struct io_rule *r)
{
	static const char *const ops[] = {
		"fsync", "dirsync", "fdatasync", "openat", "unlinkat",
		"renameat2", "ftruncate", "pwrite64"
	};
	char *field[6];
	unsigned int i, limit;

	for (i = 0; i < ARRAY_SIZE(field); ++i) {
		field[i] = strsep(&line, " ");
		if (!field[i] || !*field[i])
			return -EINVAL;
	}
	if (line || match_string(ops, ARRAY_SIZE(ops), field[0]) < 0 ||
	    strscpy(r->op, field[0], sizeof(r->op)) < 0 ||
	    kstrtou32(field[2], 10, &r->nth) ||
	    kstrtou32(field[3], 10, &r->ppm) || r->ppm > 1000000 ||
	    strscpy(r->comm, field[4], sizeof(r->comm)) < 0 ||
	    strscpy(r->path, field[5], sizeof(r->path)) < 0)
		return -EINVAL;
	if (!strcmp(field[1], "EIO"))
		r->result = -EIO;
	else if (!strcmp(field[1], "ENOSPC"))
		r->result = -ENOSPC;
	else if (!strcmp(field[1], "EMFILE"))
		r->result = -EMFILE;
	else if (!strcmp(r->op, "pwrite64") &&
		 !strncmp(field[1], "short=", 6) &&
		 !kstrtou32(field[1] + 6, 10, &limit) && limit && limit <= MAX_RW_COUNT)
		r->result = limit;
	else
		return -EINVAL;
	return 0;
}

static ssize_t install_rules(struct file *file, const char __user *buf,
			     size_t len, loff_t *pos)
{
	struct io_rule *next;
	unsigned int n = 0;
	char *input, *cursor, *line;
	int err = -EINVAL;
	u64 seed;

	if (!len || len > 16384)
		return -EINVAL;
	if (falsim_io_seed(&seed) < 0)
		return -ENODEV;
	input = memdup_user_nul(buf, len);
	if (IS_ERR(input))
		return PTR_ERR(input);
	next = kcalloc(RULE_LIMIT, sizeof(*next), GFP_KERNEL);
	if (!next) {
		kfree(input);
		return -ENOMEM;
	}
	if (memchr(input, 0, len))
		goto out;
	cursor = strim(input);
	if (!*cursor)
		goto out;
	if (!strcmp(cursor, "clear"))
		cursor = NULL;
	while ((line = strsep(&cursor, ";\n"))) {
		if (n == RULE_LIMIT || parse_rule(line, &next[n++]))
			goto out;
	}
	mutex_lock(&rule_lock);
	memcpy(rules, next, n * sizeof(*next));
	WRITE_ONCE(nr_rules, n);
	mutex_unlock(&rule_lock);
	err = len;
out:
	kfree(next);
	kfree(input);
	return err;
}

static const struct proc_ops rule_ops = { .proc_write = install_rules };

static int __init falsim_io_init(void)
{
	return proc_create("falsim-io", 0200, NULL, &rule_ops) ? 0 : -ENOMEM;
}
late_initcall(falsim_io_init);

int falsim_io_fault(const char *op, unsigned int fd, const char __user *path)
{
	char comm[TASK_COMM_LEN], *storage = NULL, *name = NULL;
	struct file *file = NULL;
	unsigned int i;
	int result = 0;
	u64 seed;

	if (!READ_ONCE(nr_rules) || current->tgid == 1 || falsim_io_seed(&seed) <= 0)
		return 0;
	if (!path) {
		file = fget(fd);
		if (!file)
			return 0;
		if (!strcmp(op, "fsync") && S_ISDIR(file_inode(file)->i_mode))
			op = "dirsync";
	}
	get_task_comm(comm, current->group_leader);
	/* Faulting user pages under the rule mutex could block another caller. */
	storage = kmalloc(PATH_MAX, GFP_KERNEL);
	if (storage) {
		if (file) {
			name = d_path(&file->f_path, storage, PATH_MAX);
			if (IS_ERR(name))
				name = NULL;
		} else if (strncpy_from_user(storage, path, PATH_MAX) > 0 &&
			   memchr(storage, 0, PATH_MAX)) {
			name = storage;
		}
	}
	mutex_lock(&rule_lock);
	for (i = 0; i < nr_rules; ++i) {
		struct io_rule *r = &rules[i];

		if (strcmp(op, r->op) ||
		    (strcmp(r->comm, "*") && strcmp(r->comm, comm)) ||
		    (strcmp(r->path, "*") && (!name || strcmp(r->path, name))))
			continue;
		r->seen++;
		if (r->nth && r->seen != r->nth)
			continue;
		if (hash_64(seed ^ ((u64)i << 32) ^ r->seen, 32) % 1000000 < r->ppm) {
			result = r->result;
			break;
		}
	}
	mutex_unlock(&rule_lock);
	kfree(storage);
	if (file)
		fput(file);
	return result;
}
