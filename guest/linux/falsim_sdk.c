// SPDX-License-Identifier: GPL-2.0
/*
 * /dev/falsim-sdk: the SDK of a Falsim node for the VMs that run inside it.
 *
 * To a VMM it is a file with an ext4 image in it, to give its guest as a
 * virtio-pmem device. The guest mounts that with `-o dax`, which any Linux
 * can, so it needs no driver of Falsim's, and finds two files there:
 *
 * - `cov` is the node's coverage region, /dev/falsim-cov. The guest's
 *   programs map it, and their stores land in the node's memory with no exit.
 * - `mark` stands for /dev/falsim. It can only be appended to, and each line
 *   appended is a mark of the node. A write to it is on the node's side as it
 *   returns, so the guest can crash right after and the mark still counts.
 *
 * Each open file has an image of its own, as a freshly made file system: a VM
 * that starts anew, or another VM, never sees what the one before it left.
 * Only `cov` is the same memory in all of them.
 *
 * This file is in fs/ext4 of the node's kernel, for the disk format's
 * structures.
 */

#include <linux/falsim_sdk.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>

#include <asm/hypervisor.h>

#include "ext4.h"
#include "ext4_extents.h"

/*
 * The image, in blocks of a page: one block group. virtio-pmem wants its size
 * to be a multiple of 2 MiB, and `cov` is on such a boundary so that a guest
 * can map it with huge pages.
 */
#define SDK_BLOCKS		16384		/* 64 MiB */
#define SDK_SIZE		((loff_t)SDK_BLOCKS << PAGE_SHIFT)
#define SDK_SUPER_BLOCK		0
#define SDK_SUPER_OFFSET	1024
#define SDK_GROUP_BLOCK		1
#define SDK_BLOCK_BITMAP	2
#define SDK_INODE_BITMAP	3
#define SDK_INODE_TABLE		4
#define SDK_ROOT_BLOCK		5
#define SDK_META_BLOCKS		6
#define SDK_COV_BLOCK		512
#define SDK_COV_BLOCKS		1024
#define SDK_MARK_BLOCK		(SDK_COV_BLOCK + SDK_COV_BLOCKS)
#define SDK_MARK_BLOCKS		(SDK_BLOCKS - SDK_MARK_BLOCK)

#define SDK_INODE_SIZE		256
#define SDK_INODES		(PAGE_SIZE / SDK_INODE_SIZE)
#define SDK_COV_INO		EXT4_GOOD_OLD_FIRST_INO
#define SDK_MARK_INO		(SDK_COV_INO + 1)

/* A longer line is more than one mark, as a longer write to /dev/falsim is. */
#define SDK_LINE_MAX		4096

static_assert(PAGE_SIZE == 4096);
static_assert(SDK_BLOCKS <= PAGE_SIZE * 8);

struct falsim_sdk {
	struct list_head list;
	struct mm_struct *mm;	/* the VMM's, to compare only */
	struct page **pages;	/* by block; none for `cov` */
	size_t read;		/* the next mark's offset in `mark` */
	__le16 mounts;		/* the superblock's count of them, last seen */
	bool lost;		/* the next mark may be at another offset */
};

/* Of every open file, its marks included. */
static DEFINE_MUTEX(falsim_sdk_lock);
static LIST_HEAD(falsim_sdk_open_files);
static phys_addr_t falsim_sdk_cov;

void falsim_sdk_set_coverage(phys_addr_t addr, size_t len)
{
	if (len == (size_t)SDK_COV_BLOCKS << PAGE_SHIFT)
		falsim_sdk_cov = addr;
}

static struct page *falsim_sdk_page(struct falsim_sdk *sdk, pgoff_t block)
{
	if (!sdk->pages[block])
		sdk->pages[block] = alloc_page(GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	return sdk->pages[block];
}

static void *falsim_sdk_block(struct falsim_sdk *sdk, pgoff_t block)
{
	return page_address(sdk->pages[block]);
}

static struct ext4_super_block *falsim_sdk_super(struct falsim_sdk *sdk)
{
	return falsim_sdk_block(sdk, SDK_SUPER_BLOCK) + SDK_SUPER_OFFSET;
}

/* An inode of `blocks` blocks from `first` on, all of them written. */
static void falsim_sdk_format_inode(struct falsim_sdk *sdk, u32 ino, umode_t mode,
				    u32 flags, u32 size, u32 first, u32 blocks)
{
	struct ext4_inode *inode = falsim_sdk_block(sdk, SDK_INODE_TABLE) +
				   (ino - 1) * SDK_INODE_SIZE;
	struct ext4_extent_header *extents = (void *)inode->i_block;
	struct ext4_extent *extent = EXT_FIRST_EXTENT(extents);

	inode->i_mode = cpu_to_le16(mode);
	inode->i_size_lo = cpu_to_le32(size);
	inode->i_links_count = cpu_to_le16(S_ISDIR(mode) ? 2 : 1);
	inode->i_blocks_lo = cpu_to_le32(blocks << (PAGE_SHIFT - SECTOR_SHIFT));
	inode->i_flags = cpu_to_le32(flags | EXT4_EXTENTS_FL);
	inode->i_extra_isize = cpu_to_le16(sizeof(*inode) - EXT4_GOOD_OLD_INODE_SIZE);

	extents->eh_magic = EXT4_EXT_MAGIC;
	extents->eh_entries = cpu_to_le16(1);
	extents->eh_max = cpu_to_le16((sizeof(inode->i_block) - sizeof(*extents)) /
				      sizeof(*extent));
	extent->ee_len = cpu_to_le16(blocks);
	extent->ee_start_lo = cpu_to_le32(first);
}

static void falsim_sdk_format_dir(void *block)
{
	static const struct {
		const char *name;
		u32 ino;
		u8 type;
	} entries[] = {
		{ ".", EXT4_ROOT_INO, EXT4_FT_DIR },
		{ "..", EXT4_ROOT_INO, EXT4_FT_DIR },
		{ "cov", SDK_COV_INO, EXT4_FT_REG_FILE },
		{ "mark", SDK_MARK_INO, EXT4_FT_REG_FILE },
	};
	size_t at = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		struct ext4_dir_entry_2 *entry = block + at;
		size_t name_len = strlen(entries[i].name);
		size_t len = i == ARRAY_SIZE(entries) - 1 ? PAGE_SIZE - at :
			     round_up(offsetof(typeof(*entry), name) + name_len, 4);

		entry->inode = cpu_to_le32(entries[i].ino);
		entry->rec_len = cpu_to_le16(len);
		entry->name_len = name_len;
		entry->file_type = entries[i].type;
		memcpy(entry->name, entries[i].name, name_len);
		at += len;
	}
}

/*
 * Makes the file system. No block is free, so `mark` gets no other than its
 * own, which it has from the start: a line is at the same offset in `mark` as
 * in the image from SDK_MARK_BLOCK on, and a full `mark` is ENOSPC.
 */
static void falsim_sdk_format(struct falsim_sdk *sdk)
{
	struct ext4_super_block *super = falsim_sdk_super(sdk);
	struct ext4_group_desc *group = falsim_sdk_block(sdk, SDK_GROUP_BLOCK);
	u8 *inodes = falsim_sdk_block(sdk, SDK_INODE_BITMAP);
	u32 ino;

	super->s_inodes_count = cpu_to_le32(SDK_INODES);
	super->s_blocks_count_lo = cpu_to_le32(SDK_BLOCKS);
	super->s_free_inodes_count = cpu_to_le32(SDK_INODES - SDK_MARK_INO);
	super->s_log_block_size = cpu_to_le32(PAGE_SHIFT - EXT4_MIN_BLOCK_LOG_SIZE);
	super->s_log_cluster_size = super->s_log_block_size;
	super->s_blocks_per_group = cpu_to_le32(PAGE_SIZE * 8);
	super->s_clusters_per_group = super->s_blocks_per_group;
	super->s_inodes_per_group = super->s_inodes_count;
	super->s_max_mnt_count = cpu_to_le16(U16_MAX);
	super->s_magic = cpu_to_le16(EXT4_SUPER_MAGIC);
	super->s_state = cpu_to_le16(EXT4_VALID_FS);
	super->s_errors = cpu_to_le16(EXT4_ERRORS_CONTINUE);
	super->s_rev_level = cpu_to_le32(EXT4_DYNAMIC_REV);
	super->s_first_ino = cpu_to_le32(EXT4_GOOD_OLD_FIRST_INO);
	super->s_inode_size = cpu_to_le16(SDK_INODE_SIZE);
	super->s_feature_incompat = cpu_to_le32(EXT4_FEATURE_INCOMPAT_FILETYPE |
						EXT4_FEATURE_INCOMPAT_EXTENTS);
	super->s_feature_ro_compat = cpu_to_le32(EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE);
	memcpy(super->s_volume_name, "falsim-sdk", 10);

	group->bg_block_bitmap_lo = cpu_to_le32(SDK_BLOCK_BITMAP);
	group->bg_inode_bitmap_lo = cpu_to_le32(SDK_INODE_BITMAP);
	group->bg_inode_table_lo = cpu_to_le32(SDK_INODE_TABLE);
	group->bg_free_inodes_count_lo = cpu_to_le16(SDK_INODES - SDK_MARK_INO);
	group->bg_used_dirs_count_lo = cpu_to_le16(1);

	memset(falsim_sdk_block(sdk, SDK_BLOCK_BITMAP), 0xff, PAGE_SIZE);
	memset(inodes, 0xff, PAGE_SIZE);
	for (ino = SDK_MARK_INO + 1; ino <= SDK_INODES; ino++)
		__clear_bit_le(ino - 1, inodes);

	falsim_sdk_format_inode(sdk, EXT4_ROOT_INO, S_IFDIR | 0755, 0, PAGE_SIZE,
				SDK_ROOT_BLOCK, 1);
	falsim_sdk_format_inode(sdk, SDK_COV_INO, S_IFREG | 0666, EXT4_DAX_FL,
				SDK_COV_BLOCKS << PAGE_SHIFT, SDK_COV_BLOCK,
				SDK_COV_BLOCKS);
	falsim_sdk_format_inode(sdk, SDK_MARK_INO, S_IFREG | 0666,
				EXT4_DAX_FL | EXT4_APPEND_FL, 0, SDK_MARK_BLOCK,
				SDK_MARK_BLOCKS);
	falsim_sdk_format_dir(falsim_sdk_block(sdk, SDK_ROOT_BLOCK));
}

/* The byte at `offset` in `mark`, or NULL where nothing was ever written. */
static u8 *falsim_sdk_mark_at(struct falsim_sdk *sdk, size_t offset)
{
	pgoff_t block = SDK_MARK_BLOCK + (offset >> PAGE_SHIFT);

	if (block >= SDK_BLOCKS || !sdk->pages[block])
		return NULL;
	return falsim_sdk_block(sdk, block) + offset_in_page(offset);
}

/* How long the next mark is, 0 when the guest has not written one whole. */
static size_t falsim_sdk_mark_len(struct falsim_sdk *sdk)
{
	size_t len = 0;
	u8 *at;

	while (len < SDK_LINE_MAX) {
		at = falsim_sdk_mark_at(sdk, sdk->read + len);
		if (!at || !*at)
			return 0;
		len++;
		if (*at == '\n')
			break;
	}
	return len;
}

/*
 * Finds the text the guest wrote where it was not expected. The marks read
 * already are zeroed, so any other byte is one that was not.
 */
static void falsim_sdk_find_mark(struct falsim_sdk *sdk)
{
	pgoff_t i;
	u8 *page, *at;

	for (i = 0; i < SDK_MARK_BLOCKS; i++) {
		page = falsim_sdk_mark_at(sdk, i << PAGE_SHIFT);
		at = page ? memchr_inv(page, 0, PAGE_SIZE) : NULL;
		if (at) {
			sdk->read = (i << PAGE_SHIFT) + (at - page);
			return;
		}
	}
}

/*
 * Takes up the marks written since the last time. A guest appends them one
 * after the other, but where it goes on is its own business when it mounts
 * the image again without having written the size of `mark` back, or was
 * restored from a snapshot onto a new image, whose first mark is at the size
 * it remembers.
 */
static void falsim_sdk_read_marks(struct falsim_sdk *sdk)
{
	__le16 mounts = READ_ONCE(falsim_sdk_super(sdk)->s_mnt_count);
	size_t len, first;
	u8 *a, *b;

	if (mounts != sdk->mounts) {
		sdk->mounts = mounts;
		sdk->lost = true;
	}
	if (sdk->lost)
		falsim_sdk_find_mark(sdk);

	while ((len = falsim_sdk_mark_len(sdk))) {
		first = min(len, PAGE_SIZE - offset_in_page(sdk->read));
		a = falsim_sdk_mark_at(sdk, sdk->read);
		b = falsim_sdk_mark_at(sdk, sdk->read + first);
		falsim_mark(a, first, b, len - first);
		memset(a, 0, first);
		if (len > first)
			memset(b, 0, len - first);
		sdk->read += len;
		sdk->lost = false;
	}
}

void falsim_sdk_poll(void)
{
	struct falsim_sdk *sdk;

	if (list_empty(&falsim_sdk_open_files))
		return;
	mutex_lock(&falsim_sdk_lock);
	list_for_each_entry(sdk, &falsim_sdk_open_files, list)
		if (sdk->mm == current->mm)
			falsim_sdk_read_marks(sdk);
	falsim_unlock(&falsim_sdk_lock);
}

static vm_fault_t falsim_sdk_fault(struct vm_fault *vmf)
{
	struct falsim_sdk *sdk = vmf->vma->vm_private_data;
	pgoff_t block = vmf->pgoff;
	struct page *page;

	if (block >= SDK_BLOCKS)
		return VM_FAULT_SIGBUS;
	if (block >= SDK_COV_BLOCK && block < SDK_COV_BLOCK + SDK_COV_BLOCKS)
		return vmf_insert_pfn(vmf->vma, vmf->address,
				      PHYS_PFN(falsim_sdk_cov) + block - SDK_COV_BLOCK);

	mutex_lock(&falsim_sdk_lock);
	if (block >= SDK_MARK_BLOCK && !sdk->pages[block])
		sdk->lost = true;
	page = falsim_sdk_page(sdk, block);
	falsim_unlock(&falsim_sdk_lock);
	if (!page)
		return VM_FAULT_OOM;
	return vmf_insert_pfn(vmf->vma, vmf->address, page_to_pfn(page));
}

static const struct vm_operations_struct falsim_sdk_vm_ops = {
	.fault	= falsim_sdk_fault,
};

/*
 * The pages are mapped by frame, so that nothing takes a reference of its own
 * to the region's, and the VMM's KVM maps them as it does a device's memory.
 */
static int falsim_sdk_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct falsim_sdk *sdk = file->private_data;

	if (vma_is_cow_mapping(vma))
		return -EINVAL;
	vm_flags_set(vma, VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = &falsim_sdk_vm_ops;
	vma->vm_private_data = sdk;
	WRITE_ONCE(sdk->mm, current->mm);
	return 0;
}

static void falsim_sdk_free(struct falsim_sdk *sdk)
{
	pgoff_t i;

	for (i = 0; i < SDK_BLOCKS; i++)
		if (sdk->pages[i])
			__free_page(sdk->pages[i]);
	kvfree(sdk->pages);
	kfree(sdk);
}

static int falsim_sdk_open(struct inode *inode, struct file *file)
{
	struct falsim_sdk *sdk;
	pgoff_t i;

	if (!falsim_sdk_cov)
		return -ENODEV;
	sdk = kzalloc_obj(*sdk, GFP_KERNEL_ACCOUNT);
	if (!sdk)
		return -ENOMEM;
	sdk->pages = kvcalloc(SDK_BLOCKS, sizeof(*sdk->pages), GFP_KERNEL_ACCOUNT);
	if (!sdk->pages) {
		kfree(sdk);
		return -ENOMEM;
	}
	for (i = 0; i < SDK_META_BLOCKS; i++) {
		if (!falsim_sdk_page(sdk, i)) {
			falsim_sdk_free(sdk);
			return -ENOMEM;
		}
	}
	falsim_sdk_format(sdk);

	mutex_lock(&falsim_sdk_lock);
	list_add_tail(&sdk->list, &falsim_sdk_open_files);
	falsim_unlock(&falsim_sdk_lock);

	/* A VMM asks the file it opened how large the device is to be. */
	i_size_write(inode, SDK_SIZE);
	file->private_data = sdk;
	return 0;
}

static int falsim_sdk_release(struct inode *inode, struct file *file)
{
	struct falsim_sdk *sdk = file->private_data;

	mutex_lock(&falsim_sdk_lock);
	list_del(&sdk->list);
	falsim_sdk_read_marks(sdk);
	falsim_unlock(&falsim_sdk_lock);
	falsim_sdk_free(sdk);
	return 0;
}

static loff_t falsim_sdk_llseek(struct file *file, loff_t offset, int whence)
{
	return fixed_size_llseek(file, offset, whence, SDK_SIZE);
}

static const struct file_operations falsim_sdk_fops = {
	.owner		= THIS_MODULE,
	.open		= falsim_sdk_open,
	.release	= falsim_sdk_release,
	.mmap		= falsim_sdk_mmap,
	.llseek		= falsim_sdk_llseek,
	/* A guest's flush of the device is a sync of the file. */
	.fsync		= noop_fsync,
};

static struct miscdevice falsim_sdk_device = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "falsim-sdk",
	.fops	= &falsim_sdk_fops,
	.mode	= 0666,
};

static int __init falsim_sdk_init(void)
{
	return falsim_running ? misc_register(&falsim_sdk_device) : 0;
}
device_initcall(falsim_sdk_init);
