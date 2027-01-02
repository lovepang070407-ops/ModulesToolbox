// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/version.h>
#if defined(CONFIG_CFI_CLANG) || defined(CONFIG_CFI)
#define RS_HAVE_KCFI 1
#endif
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fs_struct.h>
#include <linux/dcache.h>
#include <linux/seq_file.h>
#include <linux/xattr.h>
#include <linux/mount.h>
#include <linux/nsproxy.h>
#include <linux/uio.h>
#include <linux/statfs.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <asm/unistd.h>
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_ioprio_get
#define __NR_ioprio_get 31
#endif
#ifndef __NR_setpriority
#define __NR_setpriority 140
#endif
#ifndef __NR_getpriority
#define __NR_getpriority 141
#endif
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_openat
#define __NR_openat 56
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_statfs
#define __NR_statfs 43
#endif
#ifndef __NR_fstatfs
#define __NR_fstatfs 44
#endif
#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat 78
#endif
#ifndef __NR_getxattr
#define __NR_getxattr 8
#endif
#ifndef __NR_lgetxattr
#define __NR_lgetxattr 9
#endif
#ifndef __NR_listxattr
#define __NR_listxattr 11
#endif
#ifndef __NR_llistxattr
#define __NR_llistxattr 12
#endif
#ifndef __NR_mkdirat
#define __NR_mkdirat 34
#endif
#ifndef __NR_unlinkat
#define __NR_unlinkat 35
#endif
#ifndef __NR_renameat
#define __NR_renameat 38
#endif
#ifndef __NR_fchmodat
#define __NR_fchmodat 53
#endif
#ifndef __NR_utimensat
#define __NR_utimensat 88
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef __NR_statmount
#define __NR_statmount 457
#endif
#ifndef __NR_listmount
#define __NR_listmount 458
#endif
#ifdef RS_HAVE_STATMOUNT
#include <uapi/linux/mount.h>
#endif
#include <linux/string.h>
#include <linux/err.h>
#include <linux/ptrace.h>
#include <linux/atomic.h>
#include <linux/percpu.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/preempt.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/stop_machine.h>
#include <linux/delay.h>
#include <linux/namei.h>
#include <linux/stat.h>
#include <linux/kdev_t.h>
#include <linux/fcntl.h>
#include <linux/magic.h>
#include <asm/stat.h>
#include <uapi/linux/stat.h>

#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630
#endif
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x00004000U
#endif
#ifndef __NR_fstat
#define __NR_fstat 80
#endif
#define RS_SWA_MAX_ATTRS       128
#define RS_SWA_ATTR_RULES_MAX  256
#define RS_TYPE_ATTR_HASH_SZ   4096
#define RS_TYPE_ATTR_HASH_MSK  (RS_TYPE_ATTR_HASH_SZ - 1)

#include "security.h"
#include "avc_ss.h"
#include "services.h"
#include "policydb.h"
#include "symtab.h"

#define RS_VFS_MAX_PATH       384
#define RS_VFS_MAX_FILE       (4 * 1024 * 1024)
#define RS_RULE_EXEC_ONLY     (1U << 0)
#define RS_RULE_REMOVE        (1U << 1)
#define RS_RULE_NEW_FILE      (1U << 2)
#define RS_RULE_NEW_DIR       (1U << 3)
#define RS_RULE_SYMLINK       (1U << 4)

#define RS_HIDE_MAX_NAME      64
#define RS_HIDE_MAX_TYPES     256
#define RS_HIDE_HASH_SIZE     128
#define RS_HIDE_HASH_MASK     (RS_HIDE_HASH_SIZE - 1)
#define RS_HIDE_MAX_FILE      (512 * 1024)
#define RS_MAX_WRITE_OP       24
#define RS_SU_MAX_UIDS        512
#define RS_PRIO_USER          2
#define RS_IOPRIO_WHO_USER    3
#define RS_KSTAT_MIN_BUCKETS  256
#define RS_MOUNT_HIDE_MAX     64
#define RS_SWA_MAX_RULES      2048
#define RS_SWA_HASH_SIZE      256
#define RS_SWA_HASH_MASK      (RS_SWA_HASH_SIZE - 1)

static char *src_path;
static char *dst_path;
static char *rules_file;
static bool hide_se = true;
static bool hide_zw;
static bool spoof_stat;
static bool hide_mounts = true;
static bool vfs_sct = true;
static bool g_vfs_sct_active;
module_param(vfs_sct, bool, 0400);
static char *se_mode = "bl_fast";
static char *hide_file;
static char *delta_file;
module_param(src_path, charp, 0000);
module_param(dst_path, charp, 0000);
module_param(rules_file, charp, 0000);
module_param(hide_se, bool, 0000);
module_param(se_mode, charp, 0000);
module_param(hide_file, charp, 0000);
module_param(delta_file, charp, 0000);

typedef ssize_t (*rs_write_op_fn)(struct file *, char *, size_t);
typedef int (*rs_patch_nosync_fn)(void *, u32);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
typedef int (*rs_scts_fn)(const char *, u32, u32 *, gfp_t);
#else
typedef int (*rs_scts_fn)(struct selinux_state *, const char *, u32, u32 *, gfp_t);
#endif

static const char rs_nonexist_path[] = "/nonexist_path_k9";
static const char rs_fake_ctx[] = "u:object_r:invalid_ctx_k9:s0";
static const char rs_fake_swa[] = "u:object_r:invalid_ctx_k9:s0 u:object_r:invalid_ctx_k9:s0 2";
static const char rs_fake_op[] = "u:object_r:invalid_ctx_k9:s0 u:object_r:invalid_ctx_k9:s0 2 u:object_r:invalid_ctx_k9:s0";

static unsigned long (*p_kln)(const char *name);
static typeof(filp_open) *p_filp_open;
static typeof(filp_close) *p_filp_close;
static typeof(kernel_read) *p_kernel_read;
static int (*p_kern_path)(const char *, unsigned int, struct path *);
static void (*p_path_put)(const struct path *);
static int (*p_vfs_getattr_nosec)(const struct path *, struct kstat *, u32, unsigned int);
static typeof(d_path) *p_d_path;
static typeof(vfs_statfs) *p_vfs_statfs;
static typeof(vfs_getxattr) *p_vfs_getxattr;
static typeof(vfs_listxattr) *p_vfs_listxattr;
static typeof(get_unused_fd_flags) *p_get_unused_fd_flags;
static typeof(put_unused_fd) *p_put_unused_fd;
static typeof(fd_install) *p_fd_install;
static struct selinux_state *p_selinux_state;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0) && defined(__clang__)
#define RS_LEGACY_NOCFI noinline __attribute__((no_sanitize("cfi")))
#else
#define RS_LEGACY_NOCFI inline
#endif

static RS_LEGACY_NOCFI unsigned long rs_call_kln(const char *name)
{
return p_kln(name);
}

static RS_LEGACY_NOCFI struct file *rs_call_filp_open(const char *filename,
      int flags, umode_t mode)
{
return p_filp_open(filename, flags, mode);
}

static RS_LEGACY_NOCFI int rs_call_filp_close(struct file *filp, fl_owner_t id)
{
return p_filp_close(filp, id);
}

static RS_LEGACY_NOCFI ssize_t rs_call_kernel_read(struct file *file, void *buf,
   size_t count, loff_t *pos)
{
return p_kernel_read(file, buf, count, pos);
}

static RS_LEGACY_NOCFI int rs_call_kern_path(const char *name,
     unsigned int flags, struct path *path)
{
return p_kern_path(name, flags, path);
}

static RS_LEGACY_NOCFI void rs_call_path_put(const struct path *path)
{
p_path_put(path);
}

static RS_LEGACY_NOCFI int rs_call_vfs_getattr_nosec(const struct path *path,
     struct kstat *stat,
     u32 request_mask,
     unsigned int query_flags)
{
return p_vfs_getattr_nosec(path, stat, request_mask, query_flags);
}

static RS_LEGACY_NOCFI char *rs_call_d_path(const struct path *path,
    char *buf, int buflen)
{
return p_d_path ? p_d_path(path, buf, buflen) : ERR_PTR(-ENOENT);
}

static RS_LEGACY_NOCFI int rs_call_vfs_statfs(const struct path *path,
      struct kstatfs *buf)
{
return p_vfs_statfs ? p_vfs_statfs(path, buf) : -ENOENT;
}

static __maybe_unused RS_LEGACY_NOCFI ssize_t rs_call_vfs_getxattr(
const struct path *kp, const char *name, void *value, size_t size)
{
if (!p_vfs_getxattr)
return -ENOSYS;
#ifdef RS_VFS_GETXATTR_IDMAP
return p_vfs_getxattr(mnt_idmap(kp->mnt), kp->dentry, name, value, size);
#elif defined(RS_VFS_GETXATTR_USERNS)
return p_vfs_getxattr(mnt_user_ns(kp->mnt), kp->dentry, name, value, size);
#else
return p_vfs_getxattr(kp->dentry, name, value, size);
#endif
}

static __maybe_unused RS_LEGACY_NOCFI ssize_t rs_call_vfs_listxattr(
struct dentry *dentry, char *list, size_t size)
{
return p_vfs_listxattr ? p_vfs_listxattr(dentry, list, size) : -ENOSYS;
}

static __maybe_unused RS_LEGACY_NOCFI int rs_call_get_unused_fd_flags(unsigned int flags)
{
	return p_get_unused_fd_flags ? p_get_unused_fd_flags(flags) : -ENOSYS;
}

static __maybe_unused RS_LEGACY_NOCFI void rs_call_fd_install(unsigned int fd, struct file *file)
{
	if (p_fd_install)
		p_fd_install(fd, file);
}

static __maybe_unused RS_LEGACY_NOCFI void rs_call_put_unused_fd(unsigned int fd)
{
	if (p_put_unused_fd)
		p_put_unused_fd(fd);
}

static rs_write_op_fn *p_write_op;
static rs_write_op_fn orig_swc;
static rs_write_op_fn orig_swa;
static rs_scts_fn orig_scts;
static rs_patch_nosync_fn p_patch_nosync;
static void *g_blr_addr;
static u32 g_orig_blr_insn;
static void *g_spa_blr_addr;
static u32 g_orig_spa_blr_insn;
static void *g_xattr_blr_addr;
static u32 g_orig_xattr_blr_insn;
static int g_ino_swc = -1;
static int g_ino_swa = -1;

struct rs_inflight_slot {
	atomic_long_t cnt;
} ____cacheline_aligned;
static DEFINE_PER_CPU(struct rs_inflight_slot, rs_pcpu_inflight);

static __always_inline atomic_long_t *rs_inflight_enter(void)
{
	atomic_long_t *c = &raw_cpu_ptr(&rs_pcpu_inflight)->cnt;

	atomic_long_inc(c);
	return c;
}

static __always_inline void rs_inflight_exit(atomic_long_t *c)
{
	atomic_long_dec(c);
}
DEFINE_PER_CPU(unsigned long, pcpu_hit_se);

struct rs_vfs_rule {
u32 src_off;
u32 dst_off;
u32 link_off;
u16 src_len;
u16 dst_len;
u16 link_len;
u8 flags;
u32 hash;
unsigned long dst_ino;
dev_t dst_dev;
struct rs_vfs_rule *next;
};

struct rs_vfs_rm_dir {
u32 path_off;
u16 len;
u8 children_only;
u32 hash;
struct rs_vfs_rm_dir *next;
};

struct rs_hide_type {
char name[RS_HIDE_MAX_NAME];
u16 len;
u32 hash;
struct rs_hide_type *next;
};

struct rs_su_cfg {
char target[RS_VFS_MAX_PATH];
u16 target_len;
u16 uid_count;
u32 uids[RS_SU_MAX_UIDS];
};

struct rs_hide_uid_cfg {
u16 uid_count;
u32 uids[RS_SU_MAX_UIDS];
};

struct rs_root_cfg {
char su_path[RS_VFS_MAX_PATH];
char rp_path[RS_VFS_MAX_PATH];
u16 su_len;
u16 rp_len;
};

struct rs_swa_data {
	char *buf;
	u32 clr_allow;
	u32 clr_aa;
	u32 set_ad;
};

struct rs_swa_rule {
	char src[RS_HIDE_MAX_NAME];
	char tgt[RS_HIDE_MAX_NAME];
	u16 src_len;
	u16 tgt_len;
	u16 cls_id;
	u32 src_hash;
	u32 tgt_hash;
	u32 clr_allow;
	u32 clr_aa;
	u32 set_ad;
	struct rs_swa_rule *next;
};

struct rs_fa_data {
int want_ret;
};

struct rs_stat_data {
void __user *ubuf;
};

struct rs_kstatfs_spoof {
long f_type;
long f_bsize;
u64 f_blocks;
u64 f_bfree;
u64 f_bavail;
u64 f_files;
u64 f_ffree;
__kernel_fsid_t f_fsid;
long f_namelen;
long f_frsize;
long f_flags;
u8 valid;
};

struct rs_kstat_entry {
u64 match_dev;
u64 match_ino;
u64 spoof_dev;
u64 spoof_ino;
u32 spoof_uid;
u32 spoof_gid;
struct timespec64 atime;
struct timespec64 mtime;
struct timespec64 ctime;
struct timespec64 btime;
u32 blksize;
u8 has_btime;
char orig_src[RS_VFS_MAX_PATH];
u16 orig_src_len;
void *cached_mnt_ns;
u32 cached_mnt_id;
struct rs_kstatfs_spoof kfs;
struct rs_kstat_entry *next;
};

struct rs_readlink_data {
const struct rs_kstat_entry *ks;
char __user *ubuf;
int bufsiz;
};

struct rs_statfs_data {
const struct rs_kstatfs_spoof *kfs;
struct kstatfs *kbuf;
};

struct rs_mount_hide {
char path[RS_VFS_MAX_PATH];
u16 len;
u32 hide_mnt_id;
u32 spoof_mnt_id;
u64 hide_mnt_id64;
u64 spoof_mnt_id64;
struct rs_kstatfs_spoof kfs;
};

struct rs_seq_data {
struct seq_file *m;
size_t old_count;
};

struct rs_bl_patch_arg {
void *addr1;
u32 insn1;
u32 orig1;
void *addr2;
u32 insn2;
u32 orig2;
void *addr3;
u32 insn3;
u32 orig3;
int err;
};

static struct rs_su_cfg __rcu *g_su_cfg;
static struct rs_hide_uid_cfg __rcu *g_hide_uid_cfg;
static struct rs_root_cfg __rcu *g_root_cfg;
static DEFINE_MUTEX(g_su_cfg_mutex);
static bool g_module_ready;

static struct rs_vfs_rule *g_pool;
static struct rs_vfs_rule **g_buckets;
static u32 g_rule_cap;
static u32 g_hash_mask;
static int g_rule_count;
static int g_open_rule_count;
static int g_skipped_count;
static struct rs_vfs_rm_dir *g_rm_dirs;
static struct rs_vfs_rm_dir **g_rm_buckets;
static u32 g_rm_dir_cap;
static u32 g_rm_mask;
static int g_rm_dir_count;
static char *g_str_arena;
static size_t g_str_arena_cap;
static size_t g_str_arena_used;

static inline const char *rs_rule_src(const struct rs_vfs_rule *r)
{
	return g_str_arena + r->src_off;
}

static inline const char *rs_rule_dst(const struct rs_vfs_rule *r)
{
	return r->dst_len ? (g_str_arena + r->dst_off) : "";
}

static inline const char *rs_rule_link(const struct rs_vfs_rule *r)
{
	return r->link_len ? (g_str_arena + r->link_off) : "";
}

struct rs_dirent64 {
	u64 d_ino;
	s64 d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

struct rs_dir_add {
	u32 name_off;
	u16 name_len;
	u8 d_type;
	u64 d_ino;
	struct rs_dir_add *next;
};

struct rs_dir_mod {
	u64 dir_dev;
	u64 dir_ino;
	u64 self_spoof_ino;
	u64 parent_spoof_ino;
	u32 dir_off;
	u16 dir_len;
	u8 wipe_stock;
	u8 is_staged_new_dir;
	u32 add_count;
	struct rs_dir_add *adds;
	struct rs_dir_mod *next;
};

#define RS_GD_HASH_SZ   256
#define RS_GD_HASH_MASK (RS_GD_HASH_SZ - 1)
#define RS_GD_MAX_LIVE  4096
struct rs_gd_node {
const struct file *filp;
const struct dentry *dentry;
u32 next_idx;
u64 seq;
struct rs_gd_node *next;
};

static inline const char *rs_rm_dir_path(const struct rs_vfs_rm_dir *d)
{
	return g_str_arena + d->path_off;
}

static bool rs_arena_strdup(const char *str, size_t len, u32 *off_out)
{
	size_t need = len + 1;

	if (!g_str_arena || need > g_str_arena_cap ||
	    g_str_arena_used > g_str_arena_cap - need)
		return false;
	memcpy(g_str_arena + g_str_arena_used, str, need);
	*off_out = (u32)g_str_arena_used;
	g_str_arena_used += need;
	return true;
}

static struct rs_hide_type *g_hide_pool;
static struct rs_hide_type *g_hide_buckets[RS_HIDE_HASH_SIZE];
static int g_hide_count;
static struct rs_swa_rule *g_swa_pool;
static struct rs_swa_rule *g_swa_buckets[RS_SWA_HASH_SIZE];
static int g_swa_count;
static bool g_swa_exact_delta;

struct rs_swa_attr_rule {
	u32 src_hash;
	u32 tgt_hash;
	u16 src_len;
	u16 tgt_len;
	u16 cls_id;
	s16 src_bit;
	s16 tgt_bit;
	char src[RS_HIDE_MAX_NAME];
	char tgt[RS_HIDE_MAX_NAME];
	u32 clr_allow;
	u32 clr_aa;
	u32 set_ad;
};

struct rs_type_attr_node {
	u32 hash;
	u16 len;
	u64 bits[2];
	char name[RS_HIDE_MAX_NAME];
	struct rs_type_attr_node *next;
};

static struct rs_swa_attr_rule *g_swa_attr_rules;
static int g_swa_attr_count;
static struct rs_type_attr_node *g_type_attr_pool;
static struct rs_type_attr_node *g_type_attr_buckets[RS_TYPE_ATTR_HASH_SZ];
static int g_type_attr_count;

#define RS_SWA_EXC_MAX       1024
#define RS_SWA_EXC_HASH_SZ   512
#define RS_SWA_EXC_HASH_MSK  (RS_SWA_EXC_HASH_SZ - 1)

struct rs_swa_attr_exc {
	u32 attr_src_hash;
	u32 attr_tgt_hash;
	u32 exc_src_hash;
	u32 exc_tgt_hash;
	u16 attr_src_len;
	u16 attr_tgt_len;
	u16 exc_src_len;
	u16 exc_tgt_len;
	u16 cls_id;
	char attr_src[RS_HIDE_MAX_NAME];
	char attr_tgt[RS_HIDE_MAX_NAME];
	char exc_src[RS_HIDE_MAX_NAME];
	char exc_tgt[RS_HIDE_MAX_NAME];
	u32 exc_allow;
	u32 exc_aa;
	u32 exc_ad;
	struct rs_swa_attr_exc *next;
};

static struct rs_swa_attr_exc *g_swa_exc_pool;
static struct rs_swa_attr_exc *g_swa_exc_buckets[RS_SWA_EXC_HASH_SZ];
static int g_swa_exc_count;
static struct rs_kstat_entry *g_kstat_pool;
static struct rs_kstat_entry **g_kstat_buckets;
static u32 g_kstat_cap;
static u32 g_kstat_mask;
static int g_kstat_count;
static struct rs_dir_mod *g_dir_pool;
static struct rs_dir_mod **g_dir_buckets;
static struct rs_dir_add *g_dir_add_pool;
static char *g_dir_arena;
static size_t g_dir_arena_cap;
static size_t g_dir_arena_used;
static u32 g_dir_cap;
static u32 g_dir_mask;
static u32 g_dir_add_cap;
static int g_dir_count;
static int g_dir_add_count;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static DEFINE_SPINLOCK(g_gd_state_lock);
static struct rs_gd_node *g_gd_buckets[RS_GD_HASH_SZ];
static int g_gd_live_count;
static u64 g_gd_seq;
#endif
static struct rs_mount_hide *g_mount_hides;
static int g_mount_hide_count;

static atomic_t hit_open = ATOMIC_INIT(0);
static atomic_t hit_lookup = ATOMIC_INIT(0);
static atomic_t hit_exec = ATOMIC_INIT(0);
static atomic_t hit_su = ATOMIC_INIT(0);
static atomic_t hit_se = ATOMIC_INIT(0);
static atomic_t hit_swa = ATOMIC_INIT(0);
static atomic_t hit_hide_uid = ATOMIC_INIT(0);
static atomic_t hit_zw = ATOMIC_INIT(0);
static atomic_t hit_kstat = ATOMIC_INIT(0);
static atomic_t hit_mount = ATOMIC_INIT(0);

static u16 g_cls_process;
static u16 g_cls_process2;
static u16 g_cls_file;
static u16 g_cls_dir;
static u16 g_cls_capability;
static u16 g_cls_unix_stream;

static u32 g_bit_execmem;
static u32 g_bit_nosuid_trans;
static u32 g_bit_execmod;
static u32 g_bit_file_exec;
static u32 g_bit_exec_no_trans;
static u32 g_bit_file_write;
static u32 g_bit_dir_write;
static u32 g_bit_sys_chroot;
static bool g_swa_ids_ready;

static bool open_registered;
static bool lookup_registered;
static bool exec_registered;
static bool getname_registered;
static bool fa_registered;
static bool fa2_registered;
static bool getprio_registered;
static bool setprio_registered;
static bool ioprio_registered;
static bool fstatat_registered;
static bool fstat_registered;
static bool statx_registered;
static bool readlink_registered;
static bool vfs_statfs_registered;
static bool mountinfo_registered;
static bool vfsmnt_registered;
static bool vfsstat_registered;
static bool se_registered;
static bool swa_registered;
static bool bl_hook_active;
static bool spa_hook_active;
static bool xattr_hook_active;
static bool sct_fa_active;
static bool sct_fa2_active;
static bool sct_gp_active;
static bool sct_sp_active;
static bool sct_io_active;
static bool sct_nfa_active;
static bool sct_stx_active;
static bool sct_fstat_active;
static bool sct_open_active;
static bool sct_open2_active;
static bool sct_sfs_active;
static bool sct_fsfs_active;
static bool sct_gd64_active;
static bool sct_rl_active;
static bool mnt_ops_active;
static bool maps_ops_active;
static bool smaps_ops_active;
static bool maps_kp_registered;
static bool smaps_kp_registered;
static bool fdinfo_ops_active;
static bool sct_gx_active;
static bool sct_lgx_active;
static bool sct_lx_active;
static bool sct_llx_active;
static bool sct_mk_active;
static bool sct_ul_active;
static bool sct_rn_active;
static bool sct_rn2_active;
static bool sct_fcm_active;
static bool sct_fcm2_active;
static bool sct_utm_active;
static bool sct_sm_active;
static bool sct_lm_active;
static bool g_prio_fast_gp;
static bool g_prio_fast_sp;
static bool g_prio_fast_io;
#define RS_SCT_FA    (1U << 0)
#define RS_SCT_FA2   (1U << 1)
#define RS_SCT_GP    (1U << 2)
#define RS_SCT_SP    (1U << 3)
#define RS_SCT_IO    (1U << 4)
#define RS_SCT_STAT  (1U << 5)
#define RS_SCT_OPEN  (1U << 6)
#define RS_SCT_STATFS   (1U << 7)
#define RS_SCT_GETDENTS (1U << 8)
#define RS_SCT_READLINK (1U << 9)
#define RS_SCT_XATTR    (1U << 10)
#define RS_SCT_ZW_PATH  (1U << 11)
#define RS_SCT_STATMNT  (1U << 12)
#define RS_SCT_ALL      0x1fffU
static unsigned int sct_mask = RS_SCT_ALL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
typedef long (*rs_syscall_fn)(const struct pt_regs *);
static rs_syscall_fn *g_sct_fa_slot;
static rs_syscall_fn orig_sys_fa;
static rs_syscall_fn *g_sct_fa2_slot;
static rs_syscall_fn orig_sys_fa2;
static rs_syscall_fn *g_sct_gp_slot;
static rs_syscall_fn g_sct_gp_hook;
extern __attribute__((visibility("hidden"))) rs_syscall_fn orig_sys_gp;
__attribute__((used, visibility("hidden"))) rs_syscall_fn orig_sys_gp;
static rs_syscall_fn *g_sct_sp_slot;
static rs_syscall_fn g_sct_sp_hook;
extern __attribute__((visibility("hidden"))) rs_syscall_fn orig_sys_sp;
__attribute__((used, visibility("hidden"))) rs_syscall_fn orig_sys_sp;
static rs_syscall_fn *g_sct_io_slot;
static rs_syscall_fn g_sct_io_hook;
extern __attribute__((visibility("hidden"))) rs_syscall_fn orig_sys_io;
__attribute__((used, visibility("hidden"))) rs_syscall_fn orig_sys_io;
static bool g_sync_tasks_probed;
static void (*p_sync_rcu_tasks)(void);
static rs_syscall_fn *g_sct_nfa_slot;
static rs_syscall_fn orig_sys_nfa;
static rs_syscall_fn *g_sct_stx_slot;
static rs_syscall_fn orig_sys_stx;
static rs_syscall_fn *g_sct_fstat_slot;
static rs_syscall_fn orig_sys_fstat;
static rs_syscall_fn *g_sct_open_slot;
static rs_syscall_fn orig_sys_open;
static rs_syscall_fn *g_sct_open2_slot;
static rs_syscall_fn orig_sys_open2;
static rs_syscall_fn *g_sct_sfs_slot;
static rs_syscall_fn orig_sys_sfs;
static rs_syscall_fn *g_sct_fsfs_slot;
static rs_syscall_fn orig_sys_fsfs;
static rs_syscall_fn *g_sct_gd64_slot;
static rs_syscall_fn orig_sys_gd64;
static rs_syscall_fn *g_sct_rl_slot;
static rs_syscall_fn orig_sys_rl;
static __maybe_unused const struct rs_kstat_entry *rs_rl_match_proc_target(int dfd, const char __user *upath);
typedef int (*rs_seq_show_fn)(struct seq_file *m, void *v);
static rs_seq_show_fn *g_mounts_show_slot;
static rs_seq_show_fn orig_m_show;
static rs_seq_show_fn *g_maps_show_slot;
static rs_seq_show_fn orig_maps_show;
static rs_seq_show_fn *g_smaps_show_slot;
static rs_seq_show_fn orig_smaps_show;
typedef ssize_t (*rs_fop_read_iter_fn)(struct kiocb *, struct iov_iter *);
typedef ssize_t (*rs_fop_read_fn)(struct file *, char __user *, size_t, loff_t *);
static rs_fop_read_iter_fn *g_fdinfo_ri_slot;
static rs_fop_read_iter_fn orig_fdinfo_ri;
static rs_fop_read_fn *g_fdinfo_r_slot;
static rs_fop_read_fn orig_fdinfo_r;
static rs_syscall_fn *g_sct_gx_slot;
static rs_syscall_fn orig_sys_gx;
static rs_syscall_fn *g_sct_lgx_slot;
static rs_syscall_fn orig_sys_lgx;
static rs_syscall_fn *g_sct_lx_slot;
static rs_syscall_fn orig_sys_lx;
static rs_syscall_fn *g_sct_llx_slot;
static rs_syscall_fn orig_sys_llx;
static rs_syscall_fn *g_sct_mk_slot;
static rs_syscall_fn orig_sys_mk;
static rs_syscall_fn *g_sct_ul_slot;
static rs_syscall_fn orig_sys_ul;
static rs_syscall_fn *g_sct_rn_slot;
static rs_syscall_fn orig_sys_rn;
static rs_syscall_fn *g_sct_rn2_slot;
static rs_syscall_fn orig_sys_rn2;
static rs_syscall_fn *g_sct_fcm_slot;
static rs_syscall_fn orig_sys_fcm;
static rs_syscall_fn *g_sct_fcm2_slot;
static rs_syscall_fn orig_sys_fcm2;
static rs_syscall_fn *g_sct_utm_slot;
static rs_syscall_fn orig_sys_utm;
static rs_syscall_fn *g_sct_sm_slot;
static rs_syscall_fn orig_sys_sm;
static rs_syscall_fn *g_sct_lm_slot;
static rs_syscall_fn orig_sys_lm;
#endif

static inline u32 rs_fnv1a_bounded(const char *s, size_t max_len, size_t *len_out)
{
u32 h = 0x811c9dc5U;
size_t i = 0;

while (i < max_len && s[i] != '\0') {
h ^= (u8)s[i];
h *= 0x01000193U;
i++;
}
*len_out = i;
return h;
}

static int rs_resolve_kln(void)
{
struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
int ret;

if (p_kln)
return 0;

ret = register_kprobe(&kp);
if (ret < 0)
return ret;
p_kln = (unsigned long (*)(const char *))kp.addr;
unregister_kprobe(&kp);
return p_kln ? 0 : -ENOENT;
}

static int rs_resolve_fs_syms(void)
{
int ret;

if (p_filp_open && p_filp_close && p_kernel_read && p_d_path)
return 0;

ret = rs_resolve_kln();
if (ret < 0)
return ret;

p_filp_open = (void *)rs_call_kln("filp_open");
p_filp_close = (void *)rs_call_kln("filp_close");
p_kernel_read = (void *)rs_call_kln("kernel_read");
p_kern_path = (void *)rs_call_kln("kern_path");
p_path_put = (void *)rs_call_kln("path_put");
p_vfs_getattr_nosec = (void *)rs_call_kln("vfs_getattr_nosec");
p_d_path = (void *)rs_call_kln("d_path");
p_vfs_statfs = (void *)rs_call_kln("vfs_statfs");
p_vfs_getxattr = (void *)rs_call_kln("vfs_getxattr");
p_vfs_listxattr = (void *)rs_call_kln("vfs_listxattr");
p_get_unused_fd_flags = (void *)rs_call_kln("get_unused_fd_flags");
p_put_unused_fd = (void *)rs_call_kln("put_unused_fd");
p_fd_install = (void *)rs_call_kln("fd_install");
if (!p_filp_open || !p_filp_close || !p_kernel_read || !p_d_path)
return -ENOENT;
return 0;
}

static void *rs_symtab_search(struct symtab *s, const char *name)
{
u32 i;
struct hashtab_node *cur;

if (!s || !s->table.htable || !name)
return NULL;
for (i = 0; i < s->table.size; i++) {
for (cur = s->table.htable[i]; cur; cur = cur->next) {
if (cur->key && strcmp((const char *)cur->key, name) == 0)
return cur->datum;
}
}
return NULL;
}

static u32 rs_lookup_perm_bit(struct class_datum *cd, const char *perm)
{
struct perm_datum *pd;

if (!cd || !perm)
return 0;
pd = rs_symtab_search(&cd->permissions, perm);
if (!pd && cd->comdatum)
pd = rs_symtab_search(&cd->comdatum->permissions, perm);
if (!pd || pd->value == 0 || pd->value > 32)
return 0;
return 1U << (pd->value - 1);
}

static int rs_ebitmap_get_bit(const struct ebitmap *e, unsigned long bit)
{
	struct ebitmap_node *n;

	if (!e || e->highbit <= bit)
		return 0;
	for (n = e->node; n; n = n->next) {
		if (n->startbit > bit)
			return 0;
		if ((bit - n->startbit) < EBITMAP_SIZE)
			return ebitmap_node_get_bit(n, bit);
	}
	return 0;
}

static inline int rs_register_attr_val(u32 *attr_vals, int *n_attrs, u32 val)
{
	int i;

	for (i = 0; i < *n_attrs; i++) {
		if (attr_vals[i] == val)
			return i;
	}
	if (*n_attrs >= RS_SWA_MAX_ATTRS)
		return -1;
	attr_vals[*n_attrs] = val;
	return (*n_attrs)++;
}

static noinline void rs_init_swa_selinux_ids(void)
{
struct selinux_policy *pol;
struct policydb *db;
struct class_datum *cd;

if (rs_resolve_kln() < 0)
return;

p_selinux_state = (void *)rs_call_kln("selinux_state");
if (!p_selinux_state)
return;

mutex_lock(&p_selinux_state->policy_mutex);
pol = rcu_dereference_protected(p_selinux_state->policy,
lockdep_is_held(&p_selinux_state->policy_mutex));
if (!pol) {
mutex_unlock(&p_selinux_state->policy_mutex);
return;
}
db = &pol->policydb;

cd = rs_symtab_search(&db->p_classes, "process");
if (cd) {
g_cls_process = (u16)cd->value;
g_bit_execmem = rs_lookup_perm_bit(cd, "execmem");
}
cd = rs_symtab_search(&db->p_classes, "process2");
if (cd) {
g_cls_process2 = (u16)cd->value;
g_bit_nosuid_trans = rs_lookup_perm_bit(cd, "nosuid_transition");
}
cd = rs_symtab_search(&db->p_classes, "file");
if (cd) {
g_cls_file = (u16)cd->value;
g_bit_execmod = rs_lookup_perm_bit(cd, "execmod");
g_bit_file_exec = rs_lookup_perm_bit(cd, "execute");
g_bit_exec_no_trans = rs_lookup_perm_bit(cd, "execute_no_trans");
g_bit_file_write = rs_lookup_perm_bit(cd, "write");
}
cd = rs_symtab_search(&db->p_classes, "dir");
if (cd) {
g_cls_dir = (u16)cd->value;
g_bit_dir_write = rs_lookup_perm_bit(cd, "write");
}
cd = rs_symtab_search(&db->p_classes, "capability");
if (cd) {
g_cls_capability = (u16)cd->value;
g_bit_sys_chroot = rs_lookup_perm_bit(cd, "sys_chroot");
}
cd = rs_symtab_search(&db->p_classes, "unix_stream_socket");
if (cd)
g_cls_unix_stream = (u16)cd->value;

	if (delta_file && delta_file[0] && p_filp_open && p_filp_close && p_kernel_read) {
		struct file *df;
		char *dbuf = NULL;
		loff_t dpos = 0;
		ssize_t dn = 0;

		mutex_unlock(&p_selinux_state->policy_mutex);
		df = rs_call_filp_open(delta_file, O_RDONLY, 0);
		if (!IS_ERR(df)) {
			dbuf = vzalloc(RS_HIDE_MAX_FILE + 1);
			if (dbuf) {
				dn = rs_call_kernel_read(df, dbuf, RS_HIDE_MAX_FILE, &dpos);
				if (dn > 0)
					dbuf[dn] = '\0';
				else {
					vfree(dbuf);
					dbuf = NULL;
				}
			}
			rs_call_filp_close(df, NULL);
		}
		mutex_lock(&p_selinux_state->policy_mutex);
		pol = rcu_dereference_protected(p_selinux_state->policy,
						lockdep_is_held(&p_selinux_state->policy_mutex));
		if (dbuf && pol) {
			char *dp = dbuf, *dline;
			u32 *attr_vals = kcalloc(RS_SWA_MAX_ATTRS, sizeof(*attr_vals), GFP_KERNEL);
			int n_attrs = 0;

			db = &pol->policydb;
			g_swa_pool = vzalloc(sizeof(*g_swa_pool) * RS_SWA_MAX_RULES);
			if (g_swa_pool) {
				while ((dline = strsep(&dp, "\n")) != NULL) {
					char *q = strim(dline);
					char sn[RS_HIDE_MAX_NAME], tn[RS_HIDE_MAX_NAME], cn[RS_HIDE_MAX_NAME];
					u32 ca = 0, caa = 0, sad = 0, sh, th, b;
					size_t sl = 0, tl = 0;
					struct class_datum *ccd;
					struct rs_swa_rule *sr;

					if (!q[0])
						continue;
					if (strcmp(q, "# fresh=1") == 0) {
						g_swa_exact_delta = true;
						continue;
					}
					if (q[0] == '#')
						continue;
					if (q[0] == 'X' && (q[1] == ' ' || q[1] == '\t')) {
						char asn[RS_HIDE_MAX_NAME], atn[RS_HIDE_MAX_NAME];
						char esn[RS_HIDE_MAX_NAME], etn[RS_HIDE_MAX_NAME];
						size_t asl = 0, atl = 0, esl = 0, etl = 0;
						u32 ash, ath, esh, eth, eb;
						struct rs_swa_attr_exc *ex;

						if (sscanf(q + 2, "%63s %63s %63s %63s %63s %x %x %x",
							   asn, atn, cn, esn, etn, &ca, &caa, &sad) != 8)
							continue;
						ccd = rs_symtab_search(&db->p_classes, cn);
						if (!ccd || ccd->value == 0)
							continue;
						if (!g_swa_exc_pool)
							g_swa_exc_pool = vzalloc(sizeof(*g_swa_exc_pool) * RS_SWA_EXC_MAX);
						if (!g_swa_exc_pool || g_swa_exc_count >= RS_SWA_EXC_MAX)
							continue;
						ash = rs_fnv1a_bounded(asn, RS_HIDE_MAX_NAME - 1, &asl);
						ath = rs_fnv1a_bounded(atn, RS_HIDE_MAX_NAME - 1, &atl);
						esh = rs_fnv1a_bounded(esn, RS_HIDE_MAX_NAME - 1, &esl);
						eth = rs_fnv1a_bounded(etn, RS_HIDE_MAX_NAME - 1, &etl);
						eb = (esh ^ (eth * 31U) ^ (u32)ccd->value) & RS_SWA_EXC_HASH_MSK;
						ex = &g_swa_exc_pool[g_swa_exc_count++];
						ex->attr_src_hash = ash; ex->attr_tgt_hash = ath;
						ex->exc_src_hash = esh; ex->exc_tgt_hash = eth;
						ex->attr_src_len = (u16)asl; ex->attr_tgt_len = (u16)atl;
						ex->exc_src_len = (u16)esl; ex->exc_tgt_len = (u16)etl;
						ex->cls_id = (u16)ccd->value;
						memcpy(ex->attr_src, asn, asl + 1);
						memcpy(ex->attr_tgt, atn, atl + 1);
						memcpy(ex->exc_src, esn, esl + 1);
						memcpy(ex->exc_tgt, etn, etl + 1);
						ex->exc_allow = ca; ex->exc_aa = caa; ex->exc_ad = sad;
						ex->next = g_swa_exc_buckets[eb];
						g_swa_exc_buckets[eb] = ex;
						continue;
					}
					if (sscanf(q, "%63s %63s %63s %x %x %x",
						   sn, tn, cn, &ca, &caa, &sad) != 6)
						continue;
					ccd = rs_symtab_search(&db->p_classes, cn);
					if (!ccd || ccd->value == 0)
						continue;
					sh = rs_fnv1a_bounded(sn, RS_HIDE_MAX_NAME - 1, &sl);
					th = rs_fnv1a_bounded(tn, RS_HIDE_MAX_NAME - 1, &tl);
					b = (sh ^ (th * 31U) ^ (u32)ccd->value) & RS_SWA_HASH_MASK;
					for (sr = g_swa_buckets[b]; sr; sr = sr->next) {
						if (sr->cls_id == (u16)ccd->value &&
						    sr->src_hash == sh && sr->tgt_hash == th &&
						    sr->src_len == sl && sr->tgt_len == tl &&
						    memcmp(sr->src, sn, sl) == 0 &&
						    memcmp(sr->tgt, tn, tl) == 0) {
							sr->clr_allow |= ca;
							sr->clr_aa |= caa;
							sr->set_ad |= sad;
							break;
						}
					}
					{
						struct type_datum *std = rs_symtab_search(&db->p_types, sn);
						struct type_datum *ttd = rs_symtab_search(&db->p_types, tn);

						if (attr_vals && std && ttd && (std->attribute || ttd->attribute)) {
							if (!g_swa_attr_rules)
								g_swa_attr_rules = vzalloc(sizeof(*g_swa_attr_rules) * RS_SWA_ATTR_RULES_MAX);
							if (g_swa_attr_rules) {
								int ai;
								struct rs_swa_attr_rule *ar = NULL;

								for (ai = 0; ai < g_swa_attr_count; ai++) {
									if (g_swa_attr_rules[ai].cls_id == (u16)ccd->value &&
									    g_swa_attr_rules[ai].src_hash == sh &&
									    g_swa_attr_rules[ai].tgt_hash == th &&
									    g_swa_attr_rules[ai].src_len == sl &&
									    g_swa_attr_rules[ai].tgt_len == tl &&
									    memcmp(g_swa_attr_rules[ai].src, sn, sl) == 0 &&
									    memcmp(g_swa_attr_rules[ai].tgt, tn, tl) == 0) {
										ar = &g_swa_attr_rules[ai];
										break;
									}
								}
								if (ar) {
									ar->clr_allow |= ca;
									ar->clr_aa |= caa;
									ar->set_ad |= sad;
								} else if (g_swa_attr_count < RS_SWA_ATTR_RULES_MAX) {
									ar = &g_swa_attr_rules[g_swa_attr_count++];
									memcpy(ar->src, sn, sl + 1);
									memcpy(ar->tgt, tn, tl + 1);
									ar->src_len = (u16)sl;
									ar->tgt_len = (u16)tl;
									ar->cls_id = (u16)ccd->value;
									ar->src_hash = sh;
									ar->tgt_hash = th;
									ar->src_bit = std->attribute ? (s16)rs_register_attr_val(attr_vals, &n_attrs, std->value) : -1;
									ar->tgt_bit = ttd->attribute ? (s16)rs_register_attr_val(attr_vals, &n_attrs, ttd->value) : -1;
									ar->clr_allow = ca;
									ar->clr_aa = caa;
									ar->set_ad = sad;
								}
							}
							continue;
						}
					}
					if (!sr && g_swa_count < RS_SWA_MAX_RULES) {
						sr = &g_swa_pool[g_swa_count++];
						memcpy(sr->src, sn, sl + 1);
						memcpy(sr->tgt, tn, tl + 1);
						sr->src_len = (u16)sl;
						sr->tgt_len = (u16)tl;
						sr->cls_id = (u16)ccd->value;
						sr->src_hash = sh;
						sr->tgt_hash = th;
						sr->clr_allow = ca;
						sr->clr_aa = caa;
						sr->set_ad = sad;
						sr->next = g_swa_buckets[b];
						g_swa_buckets[b] = sr;
					}
				}
				if (g_swa_attr_count > 0 && n_attrs > 0 && db->type_val_to_struct && db->type_attr_map_array && db->sym_val_to_name[SYM_TYPES]) {
					u32 ti;

					g_type_attr_pool = vzalloc(sizeof(*g_type_attr_pool) * db->p_types.nprim);
					if (g_type_attr_pool) {
						for (ti = 0; ti < db->p_types.nprim; ti++) {
							u64 b0 = 0, b1 = 0;
							int ai;
							const char *tname;
							size_t tnlen = 0;
							u32 thh;
							struct rs_type_attr_node *nd;

							if (!db->type_val_to_struct[ti] || db->type_val_to_struct[ti]->attribute)
								continue;
							for (ai = 0; ai < n_attrs; ai++) {
								if (rs_ebitmap_get_bit(&db->type_attr_map_array[ti], attr_vals[ai] - 1)) {
									if (ai < 64) b0 |= (1ULL << ai);
									else b1 |= (1ULL << (ai - 64));
								}
							}
							if (!b0 && !b1)
								continue;
							tname = db->sym_val_to_name[SYM_TYPES][ti];
							if (!tname)
								continue;
							thh = rs_fnv1a_bounded(tname, RS_HIDE_MAX_NAME - 1, &tnlen);
							if (tnlen == 0 || tnlen >= RS_HIDE_MAX_NAME)
								continue;
							nd = &g_type_attr_pool[g_type_attr_count++];
							memcpy(nd->name, tname, tnlen + 1);
							nd->len = (u16)tnlen;
							nd->hash = thh;
							nd->bits[0] = b0;
							nd->bits[1] = b1;
							nd->next = g_type_attr_buckets[thh & RS_TYPE_ATTR_HASH_MSK];
							g_type_attr_buckets[thh & RS_TYPE_ATTR_HASH_MSK] = nd;
						}
					}
				}
			}
			kfree(attr_vals);
		}
		if (dbuf)
			vfree(dbuf);
	}

	mutex_unlock(&p_selinux_state->policy_mutex);
	g_swa_ids_ready = true;
}

static size_t rs_normalize_abs_path(const char *in, char *out, size_t out_sz)
{
size_t opos = 0;
const char *p = in;

if (!in || !out || out_sz < 2 || in[0] != '/')
return 0;

out[opos++] = '/';
while (*p) {
const char *seg;
size_t slen;

while (*p == '/')
p++;
if (!*p)
break;
seg = p;
while (*p && *p != '/')
p++;
slen = (size_t)(p - seg);
if (slen == 1 && seg[0] == '.')
continue;
if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
if (opos > 1) {
while (opos > 1 && out[opos - 1] != '/')
opos--;
if (opos > 1)
opos--;
}
continue;
}
if (opos > 1) {
if (opos + 1 >= out_sz)
return 0;
out[opos++] = '/';
}
if (opos + slen >= out_sz)
return 0;
memcpy(out + opos, seg, slen);
opos += slen;
}
out[opos] = '\0';
return opos;
}

static noinline const char *rs_resolve_dfd_dir(int dfd, char *dir_buf, size_t dir_sz)
{
const char *res = NULL;

if (!p_d_path || !in_task() || !current->mm)
return NULL;

if (dfd == AT_FDCWD) {
struct fs_struct *fs = current->fs;
struct path pwd;

if (!fs)
return NULL;
#if defined(RS_FS_HAS_SEQLOCK) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
read_seqlock_excl(&fs->seq);
pwd = fs->pwd;
res = rs_call_d_path(&pwd, dir_buf, (int)dir_sz);
read_sequnlock_excl(&fs->seq);
#else
spin_lock(&fs->lock);
pwd = fs->pwd;
res = rs_call_d_path(&pwd, dir_buf, (int)dir_sz);
spin_unlock(&fs->lock);
#endif
} else if (dfd >= 0) {
struct files_struct *files = current->files;
struct fdtable *fdt;
struct file *f = NULL;

if (!files)
return NULL;
spin_lock(&files->file_lock);
fdt = files_fdtable(files);
if ((unsigned int)dfd < fdt->max_fds)
f = rcu_dereference_protected(fdt->fd[dfd],
      lockdep_is_held(&files->file_lock));
if (f) {
struct path p = f->f_path;

res = rs_call_d_path(&p, dir_buf, (int)dir_sz);
}
spin_unlock(&files->file_lock);
}

if (IS_ERR_OR_NULL(res) || res[0] != '/')
return NULL;
return res;
}

static noinline size_t rs_resolve_fn_norm(int dfd, const char *name,
  char *norm, size_t norm_sz)
{
char dir_buf[RS_VFS_MAX_PATH];
char raw_buf[RS_VFS_MAX_PATH];
const char *dir;
size_t dlen, nlen;

if (!name || !name[0])
return 0;
if (name[0] == '/')
return rs_normalize_abs_path(name, norm, norm_sz);

dir = rs_resolve_dfd_dir(dfd, dir_buf, sizeof(dir_buf));
if (!dir)
return 0;
dlen = strnlen(dir, sizeof(dir_buf));
nlen = strnlen(name, sizeof(raw_buf));
if (dlen == 0 || dlen + 1 + nlen >= sizeof(raw_buf))
return 0;
memcpy(raw_buf, dir, dlen);
if (dlen == 1 && dir[0] == '/') {
memcpy(raw_buf + 1, name, nlen + 1);
} else {
raw_buf[dlen] = '/';
memcpy(raw_buf + dlen + 1, name, nlen + 1);
}
return rs_normalize_abs_path(raw_buf, norm, norm_sz);
}

static bool rs_write_fn_target(struct filename *fn, const char *dst, size_t dst_len)
{
if (!fn || !fn->uptr || dst_len == 0 || dst_len >= RS_VFS_MAX_PATH)
return false;
if (fn->name == fn->iname) {
memcpy((char *)fn->iname, dst, dst_len + 1);
return true;
}
if (strnlen(fn->name, RS_VFS_MAX_PATH) >= dst_len) {
memcpy((char *)fn->name, dst, dst_len + 1);
return true;
}
return false;
}

static bool rs_is_su_path(const char *name)
{
static const char *const paths[] = {
"/system/bin/su",
"/system/xbin/su",
"/sbin/su",
"/vendor/bin/su",
"/product/bin/su",
NULL,
};
int i;

for (i = 0; paths[i]; i++) {
if (strcmp(name, paths[i]) == 0)
return true;
}
return false;
}

static bool rs_is_rp_path(const char *name)
{
static const char *const paths[] = {
"/system/bin/resetprop",
"/system/xbin/resetprop",
"/system_ext/bin/resetprop",
"/sbin/resetprop",
"/vendor/bin/resetprop",
"/product/bin/resetprop",
NULL,
};
int i;

for (i = 0; paths[i]; i++) {
if (strcmp(name, paths[i]) == 0)
return true;
}
return false;
}

static inline bool rs_rel_may_be_su_or_rp(const char *name)
{
size_t len = strnlen(name, RS_VFS_MAX_PATH);

if (strnstr(name, "su", len))
return true;
if (strnstr(name, "resetprop", len))
return true;
return false;
}

static inline bool rs_uid_in_su_cfg(const struct rs_su_cfg *cfg)
{
u32 uid;
u16 i;

if (!cfg || cfg->uid_count == 0 || cfg->target_len == 0)
return false;
if (!in_task() || !current->mm)
return false;
uid = from_kuid(&init_user_ns, current_uid());
if (uid == 0)
return false;
for (i = 0; i < cfg->uid_count; i++) {
if (cfg->uids[i] == uid)
return true;
}
return false;
}

static inline bool rs_su_or_root_may_apply(void)
{
u32 uid;

if (!in_task() || !current->mm)
return false;
uid = from_kuid(&init_user_ns, current_uid());
if (uid == 0) {
const struct rs_root_cfg *rcfg = rcu_dereference_raw(g_root_cfg);

return rcfg && (rcfg->su_len > 0 || rcfg->rp_len > 0);
}
return rs_uid_in_su_cfg(rcu_dereference_raw(g_su_cfg));
}

static bool rs_try_su_redirect_norm(struct filename *fn, const char *norm, size_t nlen)
{
const struct rs_su_cfg *cfg;
const struct rs_root_cfg *rcfg;
u32 uid;

if (!in_task() || !current->mm || !fn || !fn->uptr)
return false;
if (!norm || nlen < 8 || norm[0] != '/')
return false;
if (norm[1] != 's' && norm[1] != 'v' && norm[1] != 'p')
return false;

uid = from_kuid(&init_user_ns, current_uid());
if (uid == 0) {
rcfg = rcu_dereference_raw(g_root_cfg);
if (!rcfg)
return false;
if (rcfg->su_len > 0 && rs_is_su_path(norm)) {
if (rs_write_fn_target(fn, rcfg->su_path, rcfg->su_len)) {
atomic_inc(&hit_su);
return true;
}
return false;
}
if (rcfg->rp_len > 0 && rs_is_rp_path(norm)) {
return rs_write_fn_target(fn, rcfg->rp_path, rcfg->rp_len);
}
return false;
}

cfg = rcu_dereference_raw(g_su_cfg);
if (!rs_uid_in_su_cfg(cfg))
return false;
if (!rs_is_su_path(norm))
return false;

if (rs_write_fn_target(fn, cfg->target, cfg->target_len)) {
atomic_inc(&hit_su);
return true;
}
return false;
}

static bool rs_match_rm_dir(const char *norm, size_t nlen)
{
	u32 h = 0x811c9dc5U;
	size_t i;

	if (likely(!g_rm_buckets || g_rm_dir_count <= 0))
		return false;
	for (i = 0; i < nlen; i++) {
		if (i > 1 && norm[i] == '/') {
			const struct rs_vfs_rm_dir *d;

			for (d = g_rm_buckets[h & g_rm_mask]; d; d = d->next) {
				if (d->hash == h && d->len == i &&
				    memcmp(norm, rs_rm_dir_path(d), i) == 0)
					return true;
			}
		}
		h ^= (u8)norm[i];
		h *= 0x01000193U;
	}
	if (nlen > 1) {
		const struct rs_vfs_rm_dir *d;

		for (d = g_rm_buckets[h & g_rm_mask]; d; d = d->next) {
			if (d->hash == h && d->len == nlen &&
			    !d->children_only &&
			    memcmp(norm, rs_rm_dir_path(d), nlen) == 0)
				return true;
		}
	}
	return false;
}

static void rs_try_redirect_norm(struct filename *fn, const char *norm, size_t nlen,
 atomic_t *counter, bool is_exec)
{
u32 h;
struct rs_vfs_rule *r;
size_t dummy = 0;

if (IS_ERR_OR_NULL(fn) || !fn->uptr || (g_rule_count <= 0 && g_rm_dir_count <= 0))
return;
if (!norm || nlen == 0 || nlen >= RS_VFS_MAX_PATH || norm[0] != '/')
return;

h = rs_fnv1a_bounded(norm, nlen, &dummy);

if (g_buckets && g_rule_count > 0) {
for (r = g_buckets[h & g_hash_mask]; r; r = r->next) {
if (r->hash == h && r->src_len == nlen &&
    memcmp(norm, rs_rule_src(r), nlen) == 0) {
if (!is_exec && (r->flags & RS_RULE_EXEC_ONLY))
return;
if (r->flags & RS_RULE_REMOVE) {
if (rs_write_fn_target(fn, rs_nonexist_path,
       sizeof(rs_nonexist_path) - 1))
atomic_inc(counter);
} else {
if (is_exec && (r->flags & RS_RULE_EXEC_ONLY) &&
    r->dst_ino && current->mm) {
struct file *exe;
bool is_self = false;

rcu_read_lock();
exe = rcu_dereference(current->mm->exe_file);
if (exe) {
struct inode *ei = file_inode(exe);

if (ei && ei->i_ino == r->dst_ino &&
    ei->i_sb && ei->i_sb->s_dev == r->dst_dev)
is_self = true;
}
rcu_read_unlock();
if (is_self)
return;
}
if (rs_write_fn_target(fn, rs_rule_dst(r), r->dst_len))
atomic_inc(counter);
}
return;
}
}
}

if (rs_match_rm_dir(norm, nlen)) {
if (rs_write_fn_target(fn, rs_nonexist_path,
       sizeof(rs_nonexist_path) - 1))
atomic_inc(counter);
}
}

static const struct rs_vfs_rule *rs_vfs_lookup_rule_norm(const char *norm, size_t nlen,
							  bool *is_remove_out)
{
	u32 h;
	struct rs_vfs_rule *r;
	size_t dummy = 0;

	*is_remove_out = false;
	if (!norm || nlen == 0 || nlen >= RS_VFS_MAX_PATH || norm[0] != '/')
		return NULL;
	h = rs_fnv1a_bounded(norm, nlen, &dummy);
	if (g_buckets && g_open_rule_count > 0) {
		for (r = g_buckets[h & g_hash_mask]; r; r = r->next) {
			if (r->hash == h && r->src_len == nlen &&
			    memcmp(norm, rs_rule_src(r), nlen) == 0) {
				if (r->flags & RS_RULE_EXEC_ONLY)
					return NULL;
				if (r->flags & RS_RULE_REMOVE) {
					*is_remove_out = true;
					return NULL;
				}
				return r;
			}
		}
	}
	if (rs_match_rm_dir(norm, nlen))
		*is_remove_out = true;
	return NULL;
}

static inline bool rs_uid_in_hide_cfg(const struct rs_hide_uid_cfg *cfg, u32 uid)
{
u16 i;

if (!cfg || cfg->uid_count == 0)
return false;
for (i = 0; i < cfg->uid_count; i++) {
if (cfg->uids[i] == uid)
return true;
}
return false;
}

static inline size_t rs_zw_skip_len(const u8 *p, size_t rem)
{
if (rem >= 2) {
if (p[0] == 0xc2 && p[1] == 0xad) return 2;                       /* U+00AD SHY */
if (p[0] == 0xcd && p[1] == 0x8f) return 2;                       /* U+034F CGJ */
if (p[0] == 0xd8 && p[1] == 0x9c) return 2;                       /* U+061C ALM */
}
if (rem >= 3) {
if (p[0] == 0xe1 && p[1] == 0x85 && (p[2] == 0x9f || p[2] == 0xa0)) return 3; /* U+115F..1160 */
if (p[0] == 0xe1 && p[1] == 0x9e && (p[2] == 0xb4 || p[2] == 0xb5)) return 3; /* U+17B4..17B5 */
if (p[0] == 0xe1 && p[1] == 0xa0 && p[2] >= 0x8b && p[2] <= 0x8f) return 3;   /* U+180B..180F MVS/FVS */
if (p[0] == 0xe2 && p[1] == 0x80 &&
    ((p[2] >= 0x8b && p[2] <= 0x8f) || (p[2] >= 0xa8 && p[2] <= 0xae))) return 3; /* U+200B..200F, 2028..202E */
if (p[0] == 0xe2 && p[1] == 0x81 && p[2] >= 0xa0 && p[2] <= 0xaf) return 3;   /* U+2060..206F */
if (p[0] == 0xe3 && p[1] == 0x85 && p[2] == 0xa4) return 3;                   /* U+3164 */
if (p[0] == 0xef && p[1] == 0xb8 && p[2] >= 0x80 && p[2] <= 0x8f) return 3;   /* U+FE00..FE0F VS1..VS16 */
if (p[0] == 0xef && p[1] == 0xbb && p[2] == 0xbf) return 3;                   /* U+FEFF BOM */
if (p[0] == 0xef && p[1] == 0xbe && p[2] == 0xa0) return 3;                   /* U+FFA0 */
if (p[0] == 0xef && p[1] == 0xbf && p[2] >= 0xb0 && p[2] <= 0xb8) return 3;   /* U+FFF0..FFF8 */
}
if (rem >= 4) {
if (p[0] == 0xf0 && p[1] == 0x9b && p[2] == 0xb2 && p[3] >= 0xa0 && p[3] <= 0xa3) return 4; /* U+1BCA0..1BCA3 */
if (p[0] == 0xf0 && p[1] == 0x9d && p[2] == 0x85 && p[3] >= 0xb3 && p[3] <= 0xba) return 4; /* U+1D173..1D17A */
if (p[0] == 0xf3 && p[1] == 0xa0 &&
    (p[2] >= 0x80 && p[2] <= 0xbf) && (p[3] >= 0x80 && p[3] <= 0xbf)) return 4;             /* U+E0000..E0FFF Tag + VS17..256 */
}
return 0;
}

static inline size_t rs_zw_ascii_casefold(const u8 *p, size_t rem, u8 *folded_ch)
{
if (rem >= 2 && p[0] == 0xc5 && p[1] == 0xbf) { /* U+017F ſ -> s */
*folded_ch = 's';
return 2;
}
if (rem >= 3 && p[0] == 0xe2 && p[1] == 0x84 && p[2] == 0xaa) { /* U+212A K -> k */
*folded_ch = 'k';
return 3;
}
return 0;
}

struct rs_zw_seg {
	u16 off;
	u16 len;
	u8 dirty;
};

static inline bool rs_zw_seg_eq(const char *norm, const struct rs_zw_seg *sg, const char *lit)
{
	size_t ll = strlen(lit);

	return sg->len == ll && memcmp(norm + sg->off, lit, ll) == 0;
}

static bool rs_zw_eval_segments(const char *dir_prefix, const char *raw, size_t rlen,
				char *norm, size_t norm_sz,
				struct rs_zw_seg *segs, int max_segs)
{
	size_t npos = 0, i = 0;
	int depth = 0, k, j;
	bool saw_zw = false, root_ok = false;

	if (raw[0] != '/' && dir_prefix && dir_prefix[0] == '/') {
		size_t di = 0, dlen = strnlen(dir_prefix, norm_sz - 1);

		while (di < dlen) {
			u16 s_off;
			u16 s_len = 0;

			while (di < dlen && dir_prefix[di] == '/')
				di++;
			if (di >= dlen)
				break;
			s_off = (u16)npos;
			while (di < dlen && dir_prefix[di] != '/') {
				unsigned char ch = (unsigned char)dir_prefix[di++];

				if (ch >= 'A' && ch <= 'Z')
					ch += 'a' - 'A';
				if (npos + 1 >= norm_sz)
					return false;
				norm[npos++] = (char)ch;
				s_len++;
			}
			if (s_len > 0 && depth < max_segs) {
				segs[depth].off = s_off;
				segs[depth].len = s_len;
				segs[depth].dirty = 0;
				depth++;
			}
		}
	}

	while (i < rlen) {
		u16 s_off, s_len = 0;
		bool seg_zw = false;

		while (i < rlen && raw[i] == '/')
			i++;
		if (i >= rlen)
			break;
		s_off = (u16)npos;
		while (i < rlen && raw[i] != '/') {
size_t skip = rs_zw_skip_len((const u8 *)raw + i, rlen - i);
unsigned char ch;
u8 fch = 0;
size_t cf;

if (skip > 0) {
seg_zw = true;
saw_zw = true;
i += skip;
continue;
}
cf = rs_zw_ascii_casefold((const u8 *)raw + i, rlen - i, &fch);
if (cf > 0) {
i += cf;
ch = fch;
} else {
ch = (unsigned char)raw[i++];
if (ch >= 'A' && ch <= 'Z')
ch += 'a' - 'A';
}
			if (npos + 1 >= norm_sz) {
				goto check_prefix_overflow;
			}
			norm[npos++] = (char)ch;
			s_len++;
		}
		if (s_len == 0) {
			if (seg_zw && depth > 0)
				segs[depth - 1].dirty = 1;
			npos = s_off;
			continue;
		}
		if (s_len == 1 && norm[s_off] == '.') {
			if (seg_zw && depth > 0)
				segs[depth - 1].dirty = 1;
			npos = s_off;
			continue;
		}
		if (s_len == 2 && norm[s_off] == '.' && norm[s_off + 1] == '.') {
			if (depth > 0)
				depth--;
			if (seg_zw && depth > 0)
				segs[depth - 1].dirty = 1;
			npos = (depth > 0) ? (size_t)(segs[depth - 1].off + segs[depth - 1].len) : 0;
			continue;
		}
		if (depth >= max_segs)
			goto check_prefix_overflow;
		segs[depth].off = s_off;
		segs[depth].len = s_len;
		segs[depth].dirty = seg_zw ? 1 : 0;
		depth++;
	}

	if (!saw_zw || depth < 2)
		return false;
	if (rs_zw_seg_eq(norm, &segs[0], "storage") ||
	    rs_zw_seg_eq(norm, &segs[0], "sdcard"))
		root_ok = true;
	else if (depth >= 2 &&
		 ((rs_zw_seg_eq(norm, &segs[0], "mnt") &&
		   (rs_zw_seg_eq(norm, &segs[1], "user") || rs_zw_seg_eq(norm, &segs[1], "runtime"))) ||
		  (rs_zw_seg_eq(norm, &segs[0], "data") && rs_zw_seg_eq(norm, &segs[1], "media"))))
		root_ok = true;
	if (!root_ok)
		return false;

	for (k = 0; k + 1 < depth; k++) {
		if (rs_zw_seg_eq(norm, &segs[k], "android") &&
		    (rs_zw_seg_eq(norm, &segs[k + 1], "data") ||
		     rs_zw_seg_eq(norm, &segs[k + 1], "obb"))) {
			for (j = 0; j <= k + 1; j++) {
				if (segs[j].dirty)
					return true;
			}
			return false;
		}
	}
	return false;

check_prefix_overflow:
	if (!saw_zw || depth == 0)
		return false;
	return rs_zw_seg_eq(norm, &segs[0], "storage") ||
	       rs_zw_seg_eq(norm, &segs[0], "sdcard") ||
	       (depth >= 2 && rs_zw_seg_eq(norm, &segs[0], "mnt"));
}

static noinline bool rs_zw_match_name(int dfd, const char *name, size_t nlen)
{
	char dir_buf[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH * 2];
	struct rs_zw_seg segs[32];
	const char *dir = NULL;
	size_t i;
	bool has_hi = false;

	if (!name || !name[0] || nlen == 0 || nlen >= RS_VFS_MAX_PATH)
		return false;
	for (i = 0; i < nlen; i++) {
		if ((u8)name[i] >= 0x80) {
			has_hi = true;
			break;
		}
	}
	if (!has_hi)
		return false;
	if (name[0] != '/')
		dir = rs_resolve_dfd_dir(dfd, dir_buf, sizeof(dir_buf));
	return rs_zw_eval_segments(dir, name, nlen, norm, sizeof(norm), segs, ARRAY_SIZE(segs));
}

static noinline bool rs_try_zw_block(int dfd, struct filename *fn)
{
u32 uid;
size_t nlen;

if (!READ_ONCE(hide_zw) || IS_ERR_OR_NULL(fn) || !fn->uptr)
return false;
if (!in_task() || !current->mm)
return false;
uid = from_kuid(&init_user_ns, current_uid());
if ((uid % 100000U) < 10000U)
return false;
if (!fn->name || !fn->name[0])
return false;
nlen = strnlen(fn->name, RS_VFS_MAX_PATH);
if (rs_zw_match_name(dfd, fn->name, nlen) &&
    rs_write_fn_target(fn, rs_nonexist_path, sizeof(rs_nonexist_path) - 1)) {
atomic_inc(&hit_zw);
return true;
}
return false;
}

static __maybe_unused __always_inline bool rs_zw_might_match_user(const char __user *upath)
{
	unsigned char c0, c1;

	if (unlikely(!upath))
		return false;
	if (unlikely(get_user(c0, (const unsigned char __user *)upath) != 0))
		return false;
	if (c0 != '/')
		return c0 != '\0';
	if (unlikely(get_user(c1, (const unsigned char __user *)(upath + 1)) != 0))
		return false;
	if (likely(c1 != '/' && c1 != '.' &&
		   (c1 | 0x20) != 's' && (c1 | 0x20) != 'm' &&
		   (c1 | 0x20) != 'd' && c1 < 0x80))
		return false;
	return true;
}

static __always_inline bool rs_buf_has_high_byte(const char *buf, size_t len)
{
	size_t i = 0;

	while (i + sizeof(u64) <= len) {
		u64 w;

		memcpy(&w, buf + i, sizeof(w));
		if (unlikely(w & 0x8080808080808080ULL))
			return true;
		i += sizeof(u64);
	}
	while (i < len) {
		if (unlikely((u8)buf[i] >= 0x80))
			return true;
		i++;
	}
	return false;
}

static __maybe_unused noinline bool rs_zw_block_long_user(int dfd, const char __user *upath)
{
	char *lbuf, *norm;
	char dir_buf[RS_VFS_MAX_PATH];
	struct rs_zw_seg *segs;
	const char *dir = NULL;
	long copied;
	bool hit = false;

	lbuf = kvmalloc(PATH_MAX, GFP_KERNEL);
	norm = kvmalloc(PATH_MAX + RS_VFS_MAX_PATH, GFP_KERNEL);
	segs = kvmalloc(sizeof(*segs) * 128, GFP_KERNEL);
	if (!lbuf || !norm || !segs)
		goto out;
	copied = strncpy_from_user(lbuf, upath, PATH_MAX - 1);
	if (copied <= 0)
		goto out;
	if (copied >= PATH_MAX)
		copied = PATH_MAX - 1;
	if (likely(!rs_buf_has_high_byte(lbuf, (size_t)copied)))
		goto out;
	lbuf[copied] = '\0';
	if (lbuf[0] != '/')
		dir = rs_resolve_dfd_dir(dfd, dir_buf, sizeof(dir_buf));
	hit = rs_zw_eval_segments(dir, lbuf, (size_t)copied, norm, PATH_MAX + RS_VFS_MAX_PATH, segs, 128);
	if (hit)
		atomic_inc(&hit_zw);
out:
	kvfree(segs);
	kvfree(norm);
	kvfree(lbuf);
	return hit;
}

static __maybe_unused noinline bool rs_zw_scan_long_tail_ascii(const char __user *upath,
							       size_t start_off)
{
	char chunk[256];
	size_t off = start_off;

	while (off < PATH_MAX) {
		size_t want = min_t(size_t, sizeof(chunk) - 1, PATH_MAX - off);
		long n = strncpy_from_user(chunk, upath + off, want);

		if (n <= 0)
			return false;
		if (rs_buf_has_high_byte(chunk, (size_t)n))
			return true;
		if ((size_t)n < want)
			return false;
		off += (size_t)n;
	}
	return false;
}

static __maybe_unused noinline bool rs_zw_should_block_user(int dfd, const char __user *upath)
{
	char raw[RS_VFS_MAX_PATH];
	long copied;
	u32 uid;

	if (unlikely(!upath))
		return false;
	uid = from_kuid(&init_user_ns, current_uid());
	if ((uid % 100000U) < 10000U)
		return false;
	copied = strncpy_from_user(raw, upath, sizeof(raw) - 1);
	if (unlikely(copied <= 0))
		return false;
	if (unlikely(copied >= (long)sizeof(raw) - 1)) {
		if (likely(!rs_buf_has_high_byte(raw, (size_t)copied) &&
			   !rs_zw_scan_long_tail_ascii(upath, (size_t)copied)))
			return false;
		return rs_zw_block_long_user(dfd, upath);
	}
	if (likely(!rs_buf_has_high_byte(raw, (size_t)copied)))
		return false;
	raw[copied] = '\0';
	if (rs_zw_match_name(dfd, raw, (size_t)copied)) {
		atomic_inc(&hit_zw);
		return true;
	}
	return false;
}

static int kp_open_pre(struct kprobe *p, struct pt_regs *regs)
{
int dfd = (int)regs->regs[0];
struct filename *fn = (struct filename *)regs->regs[1];
char norm[RS_VFS_MAX_PATH];
size_t nlen;
bool need_su;

if (IS_ERR_OR_NULL(fn) || !fn->uptr)
return 0;
if (rs_try_zw_block(dfd, fn))
return 0;

need_su = rs_su_or_root_may_apply();
if (!need_su && g_open_rule_count <= 0 && g_rm_dir_count <= 0)
return 0;
if (fn->name[0] != '/' && g_open_rule_count <= 0 && g_rm_dir_count <= 0 &&
    !rs_rel_may_be_su_or_rp(fn->name))
return 0;

nlen = rs_resolve_fn_norm(dfd, fn->name, norm, sizeof(norm));
if (nlen == 0)
return 0;
if (need_su && rs_try_su_redirect_norm(fn, norm, nlen))
return 0;
rs_try_redirect_norm(fn, norm, nlen, &hit_open, false);
return 0;
}

static int kp_lookup_pre(struct kprobe *p, struct pt_regs *regs)
{
int dfd = (int)regs->regs[0];
struct filename *fn = (struct filename *)regs->regs[1];
char norm[RS_VFS_MAX_PATH];
size_t nlen;
bool need_su;

if (IS_ERR_OR_NULL(fn) || !fn->uptr)
return 0;
if (rs_try_zw_block(dfd, fn))
return 0;

need_su = rs_su_or_root_may_apply();
if (!need_su && g_open_rule_count <= 0 && g_rm_dir_count <= 0)
return 0;
if (fn->name[0] != '/' && g_open_rule_count <= 0 && g_rm_dir_count <= 0 &&
    !rs_rel_may_be_su_or_rp(fn->name))
return 0;

nlen = rs_resolve_fn_norm(dfd, fn->name, norm, sizeof(norm));
if (nlen == 0)
return 0;
if (need_su && rs_try_su_redirect_norm(fn, norm, nlen))
return 0;
rs_try_redirect_norm(fn, norm, nlen, &hit_lookup, false);
return 0;
}

static int kp_exec_pre(struct kprobe *p, struct pt_regs *regs)
{
int dfd = (int)regs->regs[0];
struct filename *fn = (struct filename *)regs->regs[1];
char norm[RS_VFS_MAX_PATH];
size_t nlen;
bool need_su;

if (IS_ERR_OR_NULL(fn) || !fn->uptr)
return 0;
need_su = rs_su_or_root_may_apply();
if (!need_su && g_rule_count <= 0 && g_rm_dir_count <= 0)
return 0;

nlen = rs_resolve_fn_norm(dfd, fn->name, norm, sizeof(norm));
if (nlen == 0)
return 0;
if (need_su && rs_try_su_redirect_norm(fn, norm, nlen))
return 0;
rs_try_redirect_norm(fn, norm, nlen, &hit_exec, true);
return 0;
}

static int rp_getname_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
return rs_su_or_root_may_apply() ? 0 : 1;
}

static int rp_getname_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct filename *fn = (struct filename *)regs_return_value(regs);
char norm[RS_VFS_MAX_PATH];
size_t nlen;

if (IS_ERR_OR_NULL(fn) || !fn->uptr || !fn->name || fn->name[0] != '/')
return 0;
nlen = rs_normalize_abs_path(fn->name, norm, sizeof(norm));
if (nlen > 0)
rs_try_su_redirect_norm(fn, norm, nlen);
return 0;
}

static inline long rs_strncpy_user_safe(char *dst, const char __user *src, long count)
{
long n;

pagefault_disable();
n = strncpy_from_user(dst, src, count);
pagefault_enable();
return n;
}

static bool rs_match_faccessat_target(int dfd, const char __user *upath, bool is_root)
{
char raw[RS_VFS_MAX_PATH];
char norm[RS_VFS_MAX_PATH];
const struct rs_root_cfg *rcfg;
long copied;
size_t nlen;

if (!upath)
return false;
copied = rs_strncpy_user_safe(raw, upath, sizeof(raw) - 1);
if (copied <= 0)
return false;
raw[copied < (long)sizeof(raw) ? copied : (long)sizeof(raw) - 1] = '\0';
if (raw[0] != '/' && !rs_rel_may_be_su_or_rp(raw))
return false;

nlen = rs_resolve_fn_norm(dfd, raw, norm, sizeof(norm));
if (nlen == 0)
return false;

if (is_root) {
rcfg = rcu_dereference_raw(g_root_cfg);
return rcfg && ((rcfg->su_len > 0 && rs_is_su_path(norm)) ||
(rcfg->rp_len > 0 && rs_is_rp_path(norm)));
}
return rs_is_su_path(norm);
}

static inline const char *rs_pick_su_rp_target(const char *norm, bool is_root)
{
	if (is_root) {
		const struct rs_root_cfg *rcfg = rcu_dereference_raw(g_root_cfg);

		if (!rcfg)
			return NULL;
		if (rcfg->su_len > 0 && rs_is_su_path(norm))
			return rcfg->su_path;
		if (rcfg->rp_len > 0 && rs_is_rp_path(norm))
			return rcfg->rp_path;
		return NULL;
	}
	{
		const struct rs_su_cfg *cfg = rcu_dereference_raw(g_su_cfg);

		if (rs_uid_in_su_cfg(cfg) && rs_is_su_path(norm))
			return cfg->target;
	}
	return NULL;
}

static __maybe_unused noinline const char *rs_resolve_su_rp_target_long_user(int dfd,
									     const char __user *upath,
									     bool is_root)
{
	char *lbuf, *full = NULL;
	char dir_buf[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH];
	const char *ret = NULL;
	long copied;
	size_t nlen;

	lbuf = kvmalloc(PATH_MAX, GFP_KERNEL);
	if (!lbuf)
		return NULL;
	copied = strncpy_from_user(lbuf, upath, PATH_MAX - 1);
	if (copied <= 0)
		goto out;
	if (copied >= PATH_MAX)
		copied = PATH_MAX - 1;
	lbuf[copied] = '\0';
	if (lbuf[0] != '/' &&
	    !strnstr(lbuf, "su", (size_t)copied) &&
	    !strnstr(lbuf, "resetprop", (size_t)copied))
		goto out;

	if (lbuf[0] == '/') {
		nlen = rs_normalize_abs_path(lbuf, norm, sizeof(norm));
	} else {
		const char *dir = rs_resolve_dfd_dir(dfd, dir_buf, sizeof(dir_buf));
		size_t dlen;

		if (!dir)
			goto out;
		dlen = strnlen(dir, sizeof(dir_buf));
		if (dlen == 0 || dlen + 1 + (size_t)copied >= PATH_MAX)
			goto out;
		full = kvmalloc(PATH_MAX, GFP_KERNEL);
		if (!full)
			goto out;
		memcpy(full, dir, dlen);
		if (dlen == 1 && dir[0] == '/') {
			memcpy(full + 1, lbuf, (size_t)copied + 1);
		} else {
			full[dlen] = '/';
			memcpy(full + dlen + 1, lbuf, (size_t)copied + 1);
		}
		nlen = rs_normalize_abs_path(full, norm, sizeof(norm));
	}
	if (nlen > 0)
		ret = rs_pick_su_rp_target(norm, is_root);
out:
	kvfree(full);
	kvfree(lbuf);
	return ret;
}

static __maybe_unused noinline const char *rs_resolve_su_rp_target_user(int dfd, const char __user *upath,
									bool is_root)
{
	char raw[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH];
	long copied;
	size_t nlen;

	if (!upath)
		return NULL;
	copied = strncpy_from_user(raw, upath, sizeof(raw) - 1);
	if (copied <= 0)
		return NULL;
	if (unlikely(copied >= (long)sizeof(raw) - 1))
		return rs_resolve_su_rp_target_long_user(dfd, upath, is_root);
	raw[copied] = '\0';
	if (raw[0] != '/' && !rs_rel_may_be_su_or_rp(raw))
		return NULL;
	nlen = rs_resolve_fn_norm(dfd, raw, norm, sizeof(norm));
	if (nlen == 0)
		return NULL;
	return rs_pick_su_rp_target(norm, is_root);
}

static int rp_fa_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_fa_data *d = (struct rs_fa_data *)ri->data;
const struct rs_su_cfg *cfg = rcu_dereference_raw(g_su_cfg);
const struct rs_root_cfg *rcfg = rcu_dereference_raw(g_root_cfg);
const struct pt_regs *uregs;
const char __user *upath;
u32 uid;
int dfd, mode;
bool is_root;

if (!in_task() || !current->mm)
return 1;
uid = from_kuid(&init_user_ns, current_uid());
is_root = (uid == 0);
if (is_root) {
if (!rcfg || (rcfg->su_len == 0 && rcfg->rp_len == 0))
return 1;
} else if (!rs_uid_in_su_cfg(cfg)) {
return 1;
}
uregs = (const struct pt_regs *)regs->regs[0];
if (!uregs)
return 1;
dfd = (int)uregs->regs[0];
upath = (const char __user *)uregs->regs[1];
if (!rs_match_faccessat_target(dfd, upath, is_root))
return 1;

mode = (int)uregs->regs[2];
d->want_ret = (mode & 2) ? -EACCES : 0;
return 0;
}

static int rp_fa_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_fa_data *d = (struct rs_fa_data *)ri->data;

if (regs_return_value(regs) == -ENOENT) {
regs->regs[0] = (u64)(long)d->want_ret;
atomic_inc(&hit_su);
}
return 0;
}

static inline bool rs_extract_type_slice(const char *s, size_t max_len,
					 const char **out_start, size_t *out_len)
{
	size_t i = 0, t_idx, tlen;

	while (i < max_len && s[i] != ':' && s[i] != '\0')
		i++;
	if (i + 1 >= max_len || s[i] != ':')
		return false;
	i++;
	while (i < max_len && s[i] != ':' && s[i] != '\0')
		i++;
	if (i + 1 >= max_len || s[i] != ':')
		return false;
	t_idx = ++i;
	while (i < max_len && s[i] != ':' && s[i] != '\0')
		i++;
	tlen = i - t_idx;
	if (tlen == 0 || tlen >= RS_HIDE_MAX_NAME)
		return false;

	*out_start = s + t_idx;
	*out_len = tlen;
	return true;
}

static inline bool rs_is_hidden_type_slice_h(const char *tstart, size_t tlen, u32 *hash_out)
{
	u32 h;
	struct rs_hide_type *ht;
	size_t len = tlen;

	if (unlikely(tlen == 0 || tlen >= RS_HIDE_MAX_NAME)) {
		if (hash_out) *hash_out = 0;
		return false;
	}
	h = rs_fnv1a_bounded(tstart, len, &len);
	if (hash_out)
		*hash_out = h;
	if (!g_hide_pool || g_hide_count <= 0)
		return false;

	for (ht = g_hide_buckets[h & RS_HIDE_HASH_MASK]; ht; ht = ht->next) {
		if (ht->hash == h && ht->len == tlen &&
		    memcmp(tstart, ht->name, tlen) == 0)
			return true;
	}
	return false;
}

static inline bool rs_is_hidden_type_slice(const char *tstart, size_t tlen)
{
	return rs_is_hidden_type_slice_h(tstart, tlen, NULL);
}

static inline bool rs_match_hidden_context_direct(const char *scon, size_t slen)
{
	const char *tstart = NULL;
	size_t tlen = 0, off = 0, eff;

	if (!scon || slen == 0 || !g_hide_pool || g_hide_count <= 0)
		return false;

	eff = slen < PAGE_SIZE ? slen : PAGE_SIZE;
	while (off < eff && (scon[off] == ' ' || scon[off] == '\t' ||
			      scon[off] == '\n' || scon[off] == '\r'))
		off++;
	if (off >= eff)
		return false;
	if (!rs_extract_type_slice(scon + off, (eff - off) < 255 ? (eff - off) : 255, &tstart, &tlen))
		return false;

	return rs_is_hidden_type_slice(tstart, tlen);
}

static bool rs_match_hidden_context(const char *scon, u32 slen)
{
	char buf[256];
	size_t off = 0, eff, copy_len, tlen = 0;
	const char *tstart = NULL;

	if (!g_hide_pool || g_hide_count <= 0)
		return false;

	eff = slen < PAGE_SIZE ? slen : PAGE_SIZE;
	while (off < eff) {
		char tmp[64];
		size_t step = (eff - off) < sizeof(tmp) ? (eff - off) : sizeof(tmp);
		size_t k;

		if (copy_from_kernel_nofault(tmp, scon + off, step) != 0)
			return false;
		for (k = 0; k < step; k++) {
			char c = tmp[k];

			if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
				off += k;
				goto got_start;
			}
		}
		off += step;
	}
	return false;
got_start:
	copy_len = (eff - off) < sizeof(buf) - 1 ? (eff - off) : sizeof(buf) - 1;
	if (copy_from_kernel_nofault(buf, scon + off, copy_len) != 0)
		return false;
	buf[copy_len] = '\0';

	if (!rs_extract_type_slice(buf, copy_len, &tstart, &tlen))
		return false;
	return rs_is_hidden_type_slice(tstart, tlen);
}

static bool se_hook_is_core;

static int kp_se_pre(struct kprobe *p, struct pt_regs *regs)
{
const char *scon;
u32 slen;
u32 uid;
int scon_idx, len_idx;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
scon_idx = 0;
len_idx = 1;
if (se_hook_is_core) {
u32 def_sid = (u32)regs->regs[3];
int force = (int)regs->regs[5];
if (def_sid != 0 || force != 0)
return 0;
}
#else
scon_idx = 1;
len_idx = 2;
if (se_hook_is_core) {
u32 def_sid = (u32)regs->regs[4];
int force = (int)regs->regs[6];
if (def_sid != 0 || force != 0)
return 0;
}
#endif

if (!in_task() || !current->mm || g_hide_count <= 0)
return 0;

uid = from_kuid(&init_user_ns, current_uid());
if ((uid % 100000U) < 10000U)
return 0;

scon = (const char *)regs->regs[scon_idx];
slen = (u32)regs->regs[len_idx];
if (!scon || slen == 0)
return 0;

if (rs_match_hidden_context(scon, slen)) {
		regs->regs[scon_idx] = (u64)(unsigned long)rs_fake_ctx;
		regs->regs[len_idx] = sizeof(rs_fake_ctx) - 1;
		atomic_inc(&hit_se);
	}
return 0;
}

static inline bool rs_tok_eq(const char *tok, size_t len, const char *lit)
{
size_t lit_len = strlen(lit);

return len == lit_len && memcmp(tok, lit, lit_len) == 0;
}

static u32 rs_compute_swa_clear_mask(const char *st, size_t slen,
     const char *tt, size_t tlen,
     u16 tclass)
{
if (!g_swa_ids_ready || tclass == 0)
return 0;

if (rs_tok_eq(st, slen, "system_server")) {
if (rs_tok_eq(tt, tlen, "system_server") && tclass == g_cls_process)
return g_bit_execmem;
if (rs_tok_eq(tt, tlen, "adb_data_file"))
return ~0U;
return 0;
}

if (rs_tok_eq(st, slen, "zygote")) {
if (rs_tok_eq(tt, tlen, "adb_data_file") ||
    rs_tok_eq(tt, tlen, "unlabeled"))
return ~0U;
if (rs_tok_eq(tt, tlen, "zygote")) {
if (tclass == g_cls_process)
return g_bit_execmem;
if (tclass == g_cls_capability)
return g_bit_sys_chroot;
return 0;
}
if (rs_tok_eq(tt, tlen, "system_lib_file") && tclass == g_cls_file)
return g_bit_execmod;
if (rs_tok_eq(tt, tlen, "dex2oat") && tclass == g_cls_unix_stream)
return ~0U;
return 0;
}

if (rs_tok_eq(st, slen, "artd")) {
if (rs_tok_eq(tt, tlen, "artd") && tclass == g_cls_process)
return g_bit_execmem;
if (rs_tok_eq(tt, tlen, "dex2oat") && tclass == g_cls_process2)
return g_bit_nosuid_trans;
if (rs_tok_eq(tt, tlen, "adb_data_file"))
return ~0U;
return 0;
}

if (rs_tok_eq(st, slen, "installd")) {
if (rs_tok_eq(tt, tlen, "installd") && tclass == g_cls_process)
return g_bit_execmem;
if (rs_tok_eq(tt, tlen, "dex2oat") && tclass == g_cls_process2)
return g_bit_nosuid_trans;
if (rs_tok_eq(tt, tlen, "adb_data_file"))
return ~0U;
return 0;
}

if (rs_tok_eq(st, slen, "keystore")) {
if (rs_tok_eq(tt, tlen, "adb_data_file"))
return ~0U;
return 0;
}

if (rs_tok_eq(st, slen, "init")) {
if (rs_tok_eq(tt, tlen, "system_lib_file") && tclass == g_cls_file)
return g_bit_file_exec;
return 0;
}

if (rs_tok_eq(st, slen, "dex2oat")) {
if ((rs_tok_eq(tt, tlen, "dex2oat_exec") ||
     rs_tok_eq(tt, tlen, "system_linker_exec")) &&
    tclass == g_cls_file)
return g_bit_exec_no_trans;
if (rs_tok_eq(tt, tlen, "unlabeled") && tclass == g_cls_file)
return ~0U;
if (rs_tok_eq(tt, tlen, "tmpfs") && tclass == g_cls_file)
return g_bit_file_exec | g_bit_exec_no_trans | g_bit_file_write | g_bit_execmod;
return 0;
}

if (rs_tok_eq(st, slen, "shell")) {
if (rs_tok_eq(tt, tlen, "shell") && tclass == g_cls_dir)
return g_bit_dir_write;
return 0;
}

return 0;
}

static inline void rs_lookup_type_attr_bits(const char *name, size_t len, u32 h, u64 out[2])
{
	const struct rs_type_attr_node *nd;

	out[0] = 0;
	out[1] = 0;
	if (!g_type_attr_pool || g_type_attr_count <= 0)
		return;
	for (nd = g_type_attr_buckets[h & RS_TYPE_ATTR_HASH_MSK]; nd; nd = nd->next) {
		if (nd->hash == h && nd->len == len && memcmp(nd->name, name, len) == 0) {
			out[0] = nd->bits[0];
			out[1] = nd->bits[1];
			return;
		}
	}
}

static inline void rs_lookup_swa_masks_h(const char *st, size_t slen, u32 sh,
					 const char *tt, size_t tlen, u32 th,
					 u16 tclass,
					 u32 *clr_allow, u32 *clr_aa, u32 *set_ad)
{
	u32 ca = 0, caa = 0, sad = 0;

	if (g_swa_pool && g_swa_count > 0 && tclass > 0 &&
	    slen > 0 && slen < RS_HIDE_MAX_NAME &&
	    tlen > 0 && tlen < RS_HIDE_MAX_NAME) {
		u32 b = (sh ^ (th * 31U) ^ (u32)tclass) & RS_SWA_HASH_MASK;
		const struct rs_swa_rule *sr;

		for (sr = g_swa_buckets[b]; sr; sr = sr->next) {
			if (sr->cls_id == tclass && sr->src_hash == sh && sr->tgt_hash == th &&
			    sr->src_len == slen && sr->tgt_len == tlen &&
			    memcmp(sr->src, st, slen) == 0 &&
			    memcmp(sr->tgt, tt, tlen) == 0) {
				ca |= sr->clr_allow;
				caa |= sr->clr_aa;
				sad |= sr->set_ad;
				break;
			}
		}
	}
	if (unlikely(g_swa_attr_count > 0 && g_swa_attr_rules && tclass > 0)) {
		u64 sb[2], tb[2];
		int ai;

		rs_lookup_type_attr_bits(st, slen, sh, sb);
		rs_lookup_type_attr_bits(tt, tlen, th, tb);
		for (ai = 0; ai < g_swa_attr_count; ai++) {
			const struct rs_swa_attr_rule *ar = &g_swa_attr_rules[ai];
			bool sok, tok;

			if (ar->cls_id != tclass)
				continue;
			if (ar->src_bit >= 0) {
				sok = ar->src_bit < 64 ? !!(sb[0] & (1ULL << ar->src_bit))
						       : !!(sb[1] & (1ULL << (ar->src_bit - 64)));
			} else {
				sok = (ar->src_hash == sh && ar->src_len == slen &&
				       memcmp(ar->src, st, slen) == 0);
			}
			if (!sok)
				continue;
			if (ar->tgt_bit >= 0) {
				tok = ar->tgt_bit < 64 ? !!(tb[0] & (1ULL << ar->tgt_bit))
						       : !!(tb[1] & (1ULL << (ar->tgt_bit - 64)));
			} else {
				tok = (ar->tgt_hash == th && ar->tgt_len == tlen &&
				       memcmp(ar->tgt, tt, tlen) == 0);
			}
			if (!tok)
				continue;
			{
				u32 aca = ar->clr_allow, acaa = ar->clr_aa, asad = ar->set_ad;

				if (unlikely(g_swa_exc_count > 0 && g_swa_exc_pool)) {
					u32 eb = (sh ^ (th * 31U) ^ (u32)tclass) & RS_SWA_EXC_HASH_MSK;
					const struct rs_swa_attr_exc *ex;

					for (ex = g_swa_exc_buckets[eb]; ex; ex = ex->next) {
						if (ex->cls_id == tclass &&
						    ex->exc_src_hash == sh && ex->exc_tgt_hash == th &&
						    ex->exc_src_len == slen && ex->exc_tgt_len == tlen &&
						    ex->attr_src_hash == ar->src_hash && ex->attr_tgt_hash == ar->tgt_hash &&
						    ex->attr_src_len == ar->src_len && ex->attr_tgt_len == ar->tgt_len &&
						    memcmp(ex->exc_src, st, slen) == 0 &&
						    memcmp(ex->exc_tgt, tt, tlen) == 0 &&
						    memcmp(ex->attr_src, ar->src, ar->src_len) == 0 &&
						    memcmp(ex->attr_tgt, ar->tgt, ar->tgt_len) == 0) {
							aca &= ~ex->exc_allow;
							acaa &= ~ex->exc_aa;
							asad &= ~ex->exc_ad;
						}
					}
				}
				ca |= aca;
				caa |= acaa;
				sad |= asad;
			}
		}
	}
	if (!g_swa_exact_delta)
		ca |= rs_compute_swa_clear_mask(st, slen, tt, tlen, tclass);

	if (clr_allow)
		*clr_allow = ca;
	if (clr_aa)
		*clr_aa = caa;
	if (set_ad)
		*set_ad = sad;
}

static inline bool rs_parse_u16_slice(const char *s, size_t len, u16 *out)
{
	u32 v = 0;
	size_t i;

	if (len == 0 || len > 5)
		return false;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c < '0' || c > '9')
			return false;
		v = v * 10U + (u32)(c - '0');
	}
	if (v > 65535U)
		return false;
	*out = (u16)v;
	return true;
}

struct rs_swa_span {
	size_t t1_off;
	size_t t1_len;
	size_t t2_off;
	size_t t2_len;
	u8 mask_bits;
};

static inline bool rs_parse_swa_str_ex(const char *s, size_t eff,
				       u32 *clr_allow, u32 *clr_aa, u32 *set_ad,
				       bool *hidden_out, struct rs_swa_span *span)
{
	size_t p = 0, s_off, s_len, t_off, t_len, c_off, c_len;
	const char *st = NULL, *tt = NULL;
	size_t slen = 0, tlen = 0;
	u32 sh = 0, th = 0, ca = 0, caa = 0, sad = 0;
	u16 tclass = 0;

	while (p < eff && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r'))
		p++;
	s_off = p;
	while (p < eff && s[p] != ' ' && s[p] != '\t' && s[p] != '\n' && s[p] != '\r' && s[p] != '\0')
		p++;
	s_len = p - s_off;
	if (s_len == 0 || p >= eff || s[p] == '\0')
		return false;

	while (p < eff && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r'))
		p++;
	t_off = p;
	while (p < eff && s[p] != ' ' && s[p] != '\t' && s[p] != '\n' && s[p] != '\r' && s[p] != '\0')
		p++;
	t_len = p - t_off;
	if (t_len == 0 || p >= eff || s[p] == '\0')
		return false;

	while (p < eff && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r'))
		p++;
	c_off = p;
	while (p < eff && s[p] != ' ' && s[p] != '\t' && s[p] != '\n' && s[p] != '\r' && s[p] != '\0')
		p++;
	c_len = p - c_off;
	if (!rs_parse_u16_slice(s + c_off, c_len, &tclass))
		return false;

	if (!rs_extract_type_slice(s + s_off, s_len, &st, &slen))
		return false;
	if (!rs_extract_type_slice(s + t_off, t_len, &tt, &tlen))
		return false;

	{
		bool h_s = rs_is_hidden_type_slice_h(st, slen, &sh);
		bool h_t = rs_is_hidden_type_slice_h(tt, tlen, &th);

		if ((h_s || h_t) && hidden_out) {
			if (span) {
				span->t1_off = s_off; span->t1_len = s_len;
				span->t2_off = t_off; span->t2_len = t_len;
				span->mask_bits = (h_s ? 1U : 0U) | (h_t ? 2U : 0U);
			}
			*hidden_out = true;
			return true;
		}
	}

	rs_lookup_swa_masks_h(st, slen, sh, tt, tlen, th, tclass, &ca, &caa, &sad);
	if (clr_allow)
		*clr_allow = ca;
	if (clr_aa)
		*clr_aa = caa;
	if (set_ad)
		*set_ad = sad;
	return (ca | caa | sad) != 0;
}

static bool rs_nofault_next_tok(const char *src, size_t lim, size_t *pos,
				char *out, size_t out_sz, size_t *len_out)
{
	size_t p = *pos, o = 0;

	while (p < lim) {
		char tmp[64];
		size_t step = (lim - p) < sizeof(tmp) ? (lim - p) : sizeof(tmp);
		size_t k;

		if (copy_from_kernel_nofault(tmp, src + p, step) != 0)
			return false;
		for (k = 0; k < step; k++) {
			char c = tmp[k];

			if (c == '\0')
				return false;
			if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
				p += k;
				goto read_tok;
			}
		}
		p += step;
	}
	return false;
read_tok:
	while (p < lim) {
		char tmp[64];
		size_t step = (lim - p) < sizeof(tmp) ? (lim - p) : sizeof(tmp);
		size_t k;

		if (copy_from_kernel_nofault(tmp, src + p, step) != 0)
			return false;
		for (k = 0; k < step; k++) {
			char c = tmp[k];

			if (c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r') {
				p += k;
				goto done_tok;
			}
			if (o + 1 < out_sz)
				out[o++] = c;
		}
		p += step;
	}
done_tok:
	out[o] = '\0';
	*pos = p;
	*len_out = o;
	return o > 0;
}

static bool rs_parse_swa_buf(const char *src, size_t size,
			     u32 *clr_allow, u32 *clr_aa, u32 *set_ad,
			     bool *hidden_out, bool use_nofault)
{
	size_t lim;

	if (clr_allow) *clr_allow = 0;
	if (clr_aa) *clr_aa = 0;
	if (set_ad) *set_ad = 0;
	if (hidden_out) *hidden_out = false;
	if (unlikely(!src || size < 5))
		return false;

	lim = size < PAGE_SIZE ? size : PAGE_SIZE;
	if (use_nofault) {
		char t1[256], t2[256], t3[16];
		size_t l1 = 0, l2 = 0, l3 = 0, pos = 0;
		const char *st = NULL, *tt = NULL;
		size_t slen = 0, tlen = 0;
		u32 sh = 0, th = 0, ca = 0, caa = 0, sad = 0;
		u16 tclass = 0;

		if (!rs_nofault_next_tok(src, lim, &pos, t1, sizeof(t1), &l1))
			return false;
		if (!rs_nofault_next_tok(src, lim, &pos, t2, sizeof(t2), &l2))
			return false;
		if (!rs_nofault_next_tok(src, lim, &pos, t3, sizeof(t3), &l3))
			return false;
		if (!rs_parse_u16_slice(t3, l3, &tclass))
			return false;
		if (!rs_extract_type_slice(t1, l1, &st, &slen))
			return false;
		if (!rs_extract_type_slice(t2, l2, &tt, &tlen))
			return false;
		{
			bool h_s = rs_is_hidden_type_slice_h(st, slen, &sh);
			bool h_t = rs_is_hidden_type_slice_h(tt, tlen, &th);

			if ((h_s || h_t) && hidden_out) {
				*hidden_out = true;
				return true;
			}
		}
		rs_lookup_swa_masks_h(st, slen, sh, tt, tlen, th, tclass, &ca, &caa, &sad);
		if (clr_allow) *clr_allow = ca;
		if (clr_aa) *clr_aa = caa;
		if (set_ad) *set_ad = sad;
		return (ca | caa | sad) != 0;
	}
	return rs_parse_swa_str_ex(src, lim, clr_allow, clr_aa, set_ad, hidden_out, NULL);
}

static bool rs_rewrite_swa_reply(char *buf, ssize_t rv,
				 u32 clr_allow, u32 clr_aa, u32 set_ad,
				 int *out_len)
{
	char tmp[128];
	u32 allowed, decided, auditallow, auditdeny, seqno, flags;
	u32 ma, maa, mad;
	int new_len;

	if (rv <= 0 || rv >= (ssize_t)sizeof(tmp))
		return false;
	memcpy(tmp, buf, rv);
	tmp[rv] = '\0';
	if (sscanf(tmp, "%x %x %x %x %u %x",
		   &allowed, &decided, &auditallow, &auditdeny, &seqno, &flags) != 6)
		return false;

	ma = allowed & ~clr_allow;
	maa = auditallow & ~clr_aa;
	mad = auditdeny | set_ad;
	if (ma == allowed && maa == auditallow && mad == auditdeny)
		return false;

	new_len = scnprintf(buf, 128, "%x %x %x %x %u %x",
			    ma, decided, maa, mad, seqno, flags);
	if (new_len <= 0)
		return false;
	*out_len = new_len;
	return true;
}

static int rp_swa_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rs_swa_data *d = (struct rs_swa_data *)ri->data;
	u32 uid, ca = 0, caa = 0, sad = 0;
	char *kbuf;
	size_t size;

	d->buf = NULL;
	d->clr_allow = 0;
	d->clr_aa = 0;
	d->set_ad = 0;

	if (!hide_se || !g_swa_ids_ready || !in_task() || !current->mm)
		return 1;

	uid = from_kuid(&init_user_ns, current_uid());
	if ((uid % 100000U) < 10000U)
		return 1;

	kbuf = (char *)regs->regs[1];
	size = (size_t)regs->regs[2];
	if (!rs_parse_swa_buf(kbuf, size, &ca, &caa, &sad, NULL, true))
		return 1;

	d->buf = kbuf;
	d->clr_allow = ca;
	d->clr_aa = caa;
	d->set_ad = sad;
	return 0;
}

static int rp_swa_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rs_swa_data *d = (struct rs_swa_data *)ri->data;
	long rv = regs_return_value(regs);
	int new_len = 0;

	if (!d->buf || (d->clr_allow | d->clr_aa | d->set_ad) == 0)
		return 0;

	if (rs_rewrite_swa_reply(d->buf, rv, d->clr_allow, d->clr_aa, d->set_ad, &new_len)) {
		regs->regs[0] = (u64)new_len;
		atomic_inc(&hit_swa);
	}
	return 0;
}

static noinline ssize_t rs_swc_call_masked(struct file *file)
{
	char fake[sizeof(rs_fake_ctx)];

	this_cpu_inc(pcpu_hit_se);
	memcpy(fake, rs_fake_ctx, sizeof(fake));
	return orig_swc(file, fake, sizeof(fake) - 1);
}

static __always_inline ssize_t rs_hook_swc_impl(struct file *file, char *buf, size_t size)
{
	u32 uid;

	if (unlikely(size < 5) || !hide_se || g_hide_count <= 0)
		return orig_swc(file, buf, size);

	uid = from_kuid(&init_user_ns, current_uid());
	if ((uid % 100000U) < 10000U)
		return orig_swc(file, buf, size);

	if (unlikely(rs_match_hidden_context_direct(buf, size)))
		return rs_swc_call_masked(file);
	return orig_swc(file, buf, size);
}

static __maybe_unused noinline ssize_t rs_hook_swc(struct file *file, char *buf, size_t size)
{
	if (unlikely(!in_task() || !current->mm))
		return orig_swc(file, buf, size);
	return rs_hook_swc_impl(file, buf, size);
}

static char *rs_mask_hidden_tokens_alloc(const char *src, size_t size,
					 char *sbuf, size_t sbuf_sz,
					 size_t *out_len, bool *replaced_out)
{
	size_t eff, pos = 0, need = 0, opos = 0;
	const size_t fake_len = sizeof(rs_fake_ctx) - 1;
	bool replaced = false;
	char *dst;

	*out_len = 0;
	if (replaced_out)
		*replaced_out = false;
	if (!src || size == 0)
		return NULL;

	eff = strnlen(src, size < PAGE_SIZE ? size : PAGE_SIZE);
	while (pos < eff) {
		size_t start, tlen;

		while (pos < eff && (src[pos] == ' ' || src[pos] == '\t' ||
				     src[pos] == '\n' || src[pos] == '\r')) {
			need++;
			pos++;
		}
		if (pos >= eff)
			break;
		start = pos;
		while (pos < eff && src[pos] != ' ' && src[pos] != '\t' &&
		       src[pos] != '\n' && src[pos] != '\r')
			pos++;
		tlen = pos - start;
		if (tlen > 0 && rs_match_hidden_context_direct(src + start, tlen)) {
			need += fake_len;
			replaced = true;
		} else {
			need += tlen;
		}
	}
	if (!replaced)
		return NULL;
	if (sbuf && need + 1 <= sbuf_sz) {
		dst = sbuf;
	} else {
		dst = kvmalloc(need + 1, GFP_KERNEL);
		if (!dst)
			return NULL;
	}

	pos = 0;
	while (pos < eff) {
		size_t start, tlen, rlen;
		const char *rep;

		while (pos < eff && (src[pos] == ' ' || src[pos] == '\t' ||
				     src[pos] == '\n' || src[pos] == '\r'))
			dst[opos++] = src[pos++];
		if (pos >= eff)
			break;
		start = pos;
		while (pos < eff && src[pos] != ' ' && src[pos] != '\t' &&
		       src[pos] != '\n' && src[pos] != '\r')
			pos++;
		tlen = pos - start;
		if (tlen > 0 && rs_match_hidden_context_direct(src + start, tlen)) {
			rep = rs_fake_ctx;
			rlen = fake_len;
		} else {
			rep = src + start;
			rlen = tlen;
		}
		memcpy(dst + opos, rep, rlen);
		opos += rlen;
	}
	dst[opos] = '\0';
	*out_len = opos;
	if (replaced_out)
		*replaced_out = true;
	return dst;
}

static noinline ssize_t rs_swa_call_masked(struct file *file, const char *buf, size_t size,
   const struct rs_swa_span *sp)
{
char sbuf[512];
	char *dst;
	const size_t fake_len = sizeof(rs_fake_ctx) - 1;
	size_t eff, need, opos = 0, cur = 0;
	ssize_t rv;

	this_cpu_inc(pcpu_hit_se);
	if (likely(sp && sp->mask_bits && buf)) {
		eff = strnlen(buf, size < PAGE_SIZE ? size : PAGE_SIZE);
		need = eff;
		if (sp->mask_bits & 1U)
			need = need - sp->t1_len + fake_len;
		if (sp->mask_bits & 2U)
			need = need - sp->t2_len + fake_len;
		dst = (need + 1 <= sizeof(sbuf)) ? sbuf : kvmalloc(need + 1, GFP_KERNEL);
		if (dst) {
			if (sp->mask_bits & 1U) {
				memcpy(dst + opos, buf + cur, sp->t1_off - cur); opos += sp->t1_off - cur;
				memcpy(dst + opos, rs_fake_ctx, fake_len); opos += fake_len;
				cur = sp->t1_off + sp->t1_len;
			}
			if (sp->mask_bits & 2U) {
				memcpy(dst + opos, buf + cur, sp->t2_off - cur); opos += sp->t2_off - cur;
				memcpy(dst + opos, rs_fake_ctx, fake_len); opos += fake_len;
				cur = sp->t2_off + sp->t2_len;
			}
			if (eff > cur) {
				memcpy(dst + opos, buf + cur, eff - cur);
				opos += eff - cur;
			}
			dst[opos] = '\0';
			rv = orig_swa(file, dst, opos);
			if (dst != sbuf)
				kvfree(dst);
			return rv;
		}
	}
	memcpy(sbuf, rs_fake_swa, sizeof(rs_fake_swa));
	return orig_swa(file, sbuf, sizeof(rs_fake_swa) - 1);
}

static noinline ssize_t rs_swa_rewrite_cold(char *buf, ssize_t rv,
					    u32 ca, u32 caa, u32 sad)
{
	int new_len = 0;

	if (rs_rewrite_swa_reply(buf, rv, ca, caa, sad, &new_len)) {
		atomic_inc(&hit_swa);
		return new_len;
	}
	return rv;
}

static __always_inline ssize_t rs_hook_swa_impl(struct file *file, char *buf, size_t size)
{
	u32 uid, ca = 0, caa = 0, sad = 0;
	bool has_hidden = false;
	struct rs_swa_span span;
	ssize_t rv;

	if (unlikely(size < 5) || !hide_se)
		return orig_swa(file, buf, size);

	uid = from_kuid(&init_user_ns, current_uid());
	if ((uid % 100000U) < 10000U)
		return orig_swa(file, buf, size);

	span.mask_bits = 0;
	if (likely(buf))
		rs_parse_swa_str_ex(buf, size < PAGE_SIZE ? size : PAGE_SIZE, &ca, &caa, &sad, &has_hidden, &span);
	if (unlikely(has_hidden))
		return rs_swa_call_masked(file, buf, size, &span);

	rv = orig_swa(file, buf, size);
	if (unlikely(rv > 0 && (ca | caa | sad) != 0))
		return rs_swa_rewrite_cold(buf, rv, ca, caa, sad);
	return rv;
}

static __maybe_unused noinline ssize_t rs_hook_swa(struct file *file, char *buf, size_t size)
{
	if (unlikely(!in_task() || !current->mm))
		return orig_swa(file, buf, size);
	return rs_hook_swa_impl(file, buf, size);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
static __maybe_unused noinline int rs_hook_scts(const char *scontext, u32 scontext_len,
u32 *out_sid, gfp_t gfp)
#else
static __maybe_unused noinline int rs_hook_scts(struct selinux_state *state, const char *scontext,
u32 scontext_len, u32 *out_sid, gfp_t gfp)
#endif
{
atomic_long_t *inf;
int ret;

inf = rs_inflight_enter();
if (in_task() && current->mm && hide_se && g_hide_count > 0 &&
    scontext && scontext_len > 0) {
u32 uid = from_kuid(&init_user_ns, current_uid());
if ((uid % 100000U) >= 10000U &&
    rs_match_hidden_context_direct(scontext, scontext_len)) {
char fake[sizeof(rs_fake_ctx)];

this_cpu_inc(pcpu_hit_se);
memcpy(fake, rs_fake_ctx, sizeof(fake));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
ret = orig_scts(fake, sizeof(fake) - 1, out_sid, gfp);
#else
ret = orig_scts(state, fake, sizeof(fake) - 1, out_sid, gfp);
#endif
rs_inflight_exit(inf);
return ret;
}
}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
ret = orig_scts(scontext, scontext_len, out_sid, gfp);
#else
ret = orig_scts(state, scontext, scontext_len, out_sid, gfp);
#endif
rs_inflight_exit(inf);
return ret;
}

static __maybe_unused noinline int rs_cfi_patch_probe(void *addr, u32 insn)
{
return -EINVAL;
}

static __maybe_unused rs_write_op_fn rs_cfi_op_tbl[2] = {
rs_hook_swc,
rs_hook_swa,
};
static __maybe_unused rs_patch_nosync_fn rs_cfi_patch_tbl[1] = {
rs_cfi_patch_probe,
};
static __maybe_unused rs_scts_fn rs_cfi_scts_tbl[1] = {
rs_hook_scts,
};

static __maybe_unused noinline ssize_t rs_stw_call_masked(rs_write_op_fn fn,
  struct file *file,
  const char *data, size_t size)
{
char sbuf[512];
	char *masked;
	bool did_mask = false;
	size_t mlen = 0;
	ssize_t rv;

	this_cpu_inc(pcpu_hit_se);
	masked = rs_mask_hidden_tokens_alloc(data, size, sbuf, sizeof(sbuf), &mlen, &did_mask);
	if (masked && did_mask && mlen > 0) {
		rv = fn(file, masked, mlen);
		if (masked != sbuf)
			kvfree(masked);
		return rv;
	}
	if (masked && masked != sbuf)
		kvfree(masked);
	memcpy(sbuf, rs_fake_op, sizeof(rs_fake_op));
	return fn(file, sbuf, sizeof(rs_fake_op) - 1);
}

static __maybe_unused noinline ssize_t rs_stw_dispatch(struct file *file, char *data, size_t size)
{
unsigned long ino;
rs_write_op_fn fn;
atomic_long_t *inf;
ssize_t rv;

inf = rs_inflight_enter();
ino = file_inode(file)->i_ino;
if (ino == (unsigned long)g_ino_swc) {
		rv = rs_hook_swc_impl(file, data, size);
	} else if (ino == (unsigned long)g_ino_swa) {
		rv = rs_hook_swa_impl(file, data, size);
} else if (ino < RS_MAX_WRITE_OP && p_write_op) {
fn = READ_ONCE(p_write_op[ino]);
if (!fn) {
rv = -EINVAL;
} else if (in_task() && current->mm && hide_se && g_hide_count > 0 &&
   data && size > 0 &&
   (from_kuid(&init_user_ns, current_uid()) % 100000U) >= 10000U) {
size_t eff = strnlen(data, size < PAGE_SIZE ? size : PAGE_SIZE);
size_t pos = 0;
bool bad = false;

while (pos < eff) {
size_t start, tlen;

while (pos < eff && (data[pos] == ' ' || data[pos] == '\t' ||
     data[pos] == '\n' || data[pos] == '\r'))
pos++;
if (pos >= eff)
break;
start = pos;
while (pos < eff && data[pos] != ' ' && data[pos] != '\t' &&
       data[pos] != '\n' && data[pos] != '\r')
pos++;
tlen = pos - start;
if (tlen > 0 && rs_match_hidden_context_direct(data + start, tlen)) {
bad = true;
break;
}
}
if (bad) {
				rv = rs_stw_call_masked(fn, file, data, size);
			} else {
rv = fn(file, data, size);
}
} else {
rv = fn(file, data, size);
}
} else {
rv = -EINVAL;
}
rs_inflight_exit(inf);
return rv;
}

static long rs_total_inflight(void)
{
	long sum = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		sum += atomic_long_read(&per_cpu(rs_pcpu_inflight, cpu).cnt);
	return sum;
}

static int rs_apply_bl_stop(void *data)
{
struct rs_bl_patch_arg *arg = data;
int err = 0;

if (arg->addr1) {
err = p_patch_nosync(arg->addr1, arg->insn1);
if (err)
goto out_err;
}
if (arg->addr2) {
err = p_patch_nosync(arg->addr2, arg->insn2);
if (err)
goto rollback1;
}
if (arg->addr3) {
err = p_patch_nosync(arg->addr3, arg->insn3);
if (err)
goto rollback2;
}
arg->err = 0;
return 0;

rollback2:
if (arg->addr2)
(void)p_patch_nosync(arg->addr2, arg->orig2);
rollback1:
if (arg->addr1)
(void)p_patch_nosync(arg->addr1, arg->orig1);
out_err:
arg->err = err;
return err;
}

static __maybe_unused bool rs_encode_bl(void *pc, void *target, u32 *out_insn)
{
s64 diff = (s64)(unsigned long)target - (s64)(unsigned long)pc;

if (diff < -0x08000000LL || diff > 0x07fffffcLL || (diff & 3) != 0)
return false;
*out_insn = 0x94000000U | (u32)((diff >> 2) & 0x03ffffff);
return true;
}

static noinline bool rs_try_install_bl_hook(void)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
return false;
#else
void *stw_addr, *spa_addr, *xattr_addr;
u32 insns[384];
int i, found = 0, blr_idx = -1, spa_found = 0, spa_bl_idx = -1;
int xattr_found = 0, xattr_bl_idx = -1;
u32 bl_insn1 = 0, bl_insn2 = 0, bl_insn3 = 0;
struct rs_bl_patch_arg arg;

if (rs_resolve_kln() < 0)
return false;

stw_addr = (void *)rs_call_kln("selinux_transaction_write");
spa_addr = (void *)rs_call_kln("selinux_setprocattr");
xattr_addr = (void *)rs_call_kln("selinux_inode_setxattr");
p_write_op = (rs_write_op_fn *)rs_call_kln("write_op");
orig_swc = (rs_write_op_fn)rs_call_kln("sel_write_context");
orig_swa = (rs_write_op_fn)rs_call_kln("sel_write_access");
orig_scts = (rs_scts_fn)rs_call_kln("security_context_to_sid");
p_patch_nosync = (rs_patch_nosync_fn)rs_call_kln("aarch64_insn_patch_text_nosync");
if (!stw_addr || !spa_addr || !xattr_addr || !p_write_op || !orig_swc ||
    !orig_swa || !orig_scts || !p_patch_nosync)
return false;

g_ino_swc = -1;
g_ino_swa = -1;
for (i = 0; i < RS_MAX_WRITE_OP; i++) {
rs_write_op_fn slot = NULL;

if (copy_from_kernel_nofault(&slot, &p_write_op[i], sizeof(slot)) != 0)
break;
if (slot == orig_swc)
g_ino_swc = i;
else if (slot == orig_swa)
g_ino_swa = i;
if (g_ino_swc >= 0 && g_ino_swa >= 0)
break;
}
if (g_ino_swc < 0 || g_ino_swa < 0)
return false;

#ifdef RS_HAVE_KCFI
{
u32 swc_cfi = 0, swa_cfi = 0, mod_op_cfi = 0, mod_swa_cfi = 0;
u32 patch_cfi = 0, mod_patch_cfi = 0, scts_cfi = 0, mod_scts_cfi = 0;

if (copy_from_kernel_nofault(&swc_cfi, (const char *)orig_swc - 4, 4) != 0 ||
    copy_from_kernel_nofault(&swa_cfi, (const char *)orig_swa - 4, 4) != 0 ||
    copy_from_kernel_nofault(&patch_cfi, (const char *)p_patch_nosync - 4, 4) != 0 ||
    copy_from_kernel_nofault(&scts_cfi, (const char *)orig_scts - 4, 4) != 0)
return false;
mod_op_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_op_tbl[0]) - 4);
mod_swa_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_op_tbl[1]) - 4);
mod_patch_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_patch_tbl[0]) - 4);
mod_scts_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_scts_tbl[0]) - 4);
if (swc_cfi != mod_op_cfi || swa_cfi != mod_swa_cfi ||
    patch_cfi != mod_patch_cfi || scts_cfi != mod_scts_cfi) {
pr_info("rs_vfs: bl fallback (cfi mismatch swc=%x/%x scts=%x/%x patch=%x/%x)\n",
swc_cfi, mod_op_cfi, scts_cfi, mod_scts_cfi, patch_cfi, mod_patch_cfi);
return false;
}
}
#endif

memset(insns, 0, sizeof(insns));
for (i = 0; i < 128; i++) {
if (copy_from_kernel_nofault(&insns[i], (const u32 *)stw_addr + i, 4) != 0)
break;
if (i > 0 && insns[i] == 0xd503233fU)
break;
}
for (i = 1; i + 1 < 128; i++) {
if ((insns[i] & 0xffe0001fU) == 0xd4200000U &&
    (insns[i + 1] & 0xfffffc1fU) == 0xd63f0000U) {
int j;
bool has_ldur = false;

for (j = i - 1; j >= 0 && j >= i - 6; j--) {
if ((insns[j] & 0xfffffc00U) == 0xb85fc000U) {
has_ldur = true;
break;
}
}
if (has_ldur) {
blr_idx = i + 1;
found++;
}
}
}
if (found != 1 || blr_idx < 0)
return false;

memset(insns, 0, sizeof(insns));
for (i = 0; i < ARRAY_SIZE(insns); i++) {
if (copy_from_kernel_nofault(&insns[i], (const u32 *)spa_addr + i, 4) != 0)
break;
if (i > 0 && insns[i] == 0xd503233fU)
break;
if ((insns[i] & 0xfc000000U) == 0x94000000U) {
s32 imm26 = ((s32)(insns[i] << 6)) >> 6;
void *pc = (u32 *)spa_addr + i;
void *tgt = (void *)((unsigned long)pc + ((s64)imm26 << 2));

if (tgt == (void *)orig_scts) {
spa_bl_idx = i;
spa_found++;
}
}
}
if (spa_found != 1 || spa_bl_idx < 0)
return false;

g_spa_blr_addr = (u32 *)spa_addr + spa_bl_idx;
g_orig_spa_blr_insn = insns[spa_bl_idx];

memset(insns, 0, sizeof(insns));
for (i = 0; i < ARRAY_SIZE(insns); i++) {
if (copy_from_kernel_nofault(&insns[i], (const u32 *)xattr_addr + i, 4) != 0)
break;
if (i > 0 && insns[i] == 0xd503233fU)
break;
if ((insns[i] & 0xfc000000U) == 0x94000000U) {
s32 imm26 = ((s32)(insns[i] << 6)) >> 6;
void *pc = (u32 *)xattr_addr + i;
void *tgt = (void *)((unsigned long)pc + ((s64)imm26 << 2));

if (tgt == (void *)orig_scts) {
xattr_bl_idx = i;
xattr_found++;
}
}
}
if (xattr_found != 1 || xattr_bl_idx < 0)
return false;

g_blr_addr = (u32 *)stw_addr + blr_idx;
if (copy_from_kernel_nofault(&g_orig_blr_insn, g_blr_addr, 4) != 0)
return false;
g_xattr_blr_addr = (u32 *)xattr_addr + xattr_bl_idx;
g_orig_xattr_blr_insn = insns[xattr_bl_idx];

if (!rs_encode_bl(g_blr_addr, (void *)rs_stw_dispatch, &bl_insn1) ||
    !rs_encode_bl(g_spa_blr_addr, (void *)rs_hook_scts, &bl_insn2) ||
    !rs_encode_bl(g_xattr_blr_addr, (void *)rs_hook_scts, &bl_insn3))
return false;

arg.addr1 = g_blr_addr;
arg.insn1 = bl_insn1;
arg.orig1 = g_orig_blr_insn;
arg.addr2 = g_spa_blr_addr;
arg.insn2 = bl_insn2;
arg.orig2 = g_orig_spa_blr_insn;
arg.addr3 = g_xattr_blr_addr;
arg.insn3 = bl_insn3;
arg.orig3 = g_orig_xattr_blr_insn;
arg.err = -EINVAL;

if (stop_machine(rs_apply_bl_stop, &arg, NULL) != 0 || arg.err != 0)
return false;

bl_hook_active = true;
spa_hook_active = true;
xattr_hook_active = true;
return true;
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static __maybe_unused noinline long rs_fa_su_slow(const struct pt_regs *regs, long rv)
{
if (in_task() && current->mm) {
u32 uid = from_kuid(&init_user_ns, current_uid());
const struct rs_root_cfg *rcfg;
const struct rs_su_cfg *cfg;
bool is_root = (uid == 0);
bool check = false;

if (is_root) {
rcfg = rcu_dereference_raw(g_root_cfg);
check = (rcfg && (rcfg->su_len > 0 || rcfg->rp_len > 0));
} else {
cfg = rcu_dereference_raw(g_su_cfg);
check = rs_uid_in_su_cfg(cfg);
}
if (check) {
int dfd = (int)regs->regs[0];
const char __user *upath = (const char __user *)regs->regs[1];
int mode = (int)regs->regs[2];

if (rs_match_faccessat_target(dfd, upath, is_root)) {
atomic_inc(&hit_su);
return (mode & 2) ? -EACCES : 0;
}
}
}
return rv;
}

static __maybe_unused noinline long rs_vfs_fa_cold(const struct pt_regs *regs, bool *handled);
static __maybe_unused noinline long rs_vfs_open_do(int dfd, const char __user *upath, int flags, umode_t mode, bool *handled);
static __maybe_unused noinline long rs_vfs_open2_cold(const struct pt_regs *regs, bool *handled);
static __maybe_unused noinline long rs_vfs_nfa_cold(const struct pt_regs *regs, bool *handled);
static __maybe_unused noinline long rs_vfs_stx_cold(const struct pt_regs *regs, bool *handled);

static __maybe_unused noinline long rs_hook_sys_faccessat(const struct pt_regs *regs)
{
atomic_long_t *inf;
long rv;

inf = rs_inflight_enter();
if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0],
     (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = 0;
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;
		rv = rs_vfs_fa_cold(regs, &h);
		if (h) { rs_inflight_exit(inf); return rv; }
	}
	rv = orig_sys_fa(regs);
if (unlikely(rv == -ENOENT && regs && rs_su_or_root_may_apply()))
		rv = rs_fa_su_slow(regs, rv);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_faccessat2(const struct pt_regs *regs)
{
atomic_long_t *inf;
long rv;

inf = rs_inflight_enter();
if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0],
     (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = 0;
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;
		rv = rs_vfs_fa_cold(regs, &h);
		if (h) { rs_inflight_exit(inf); return rv; }
	}
	rv = orig_sys_fa2(regs);
if (unlikely(rv == -ENOENT && regs && rs_su_or_root_may_apply()))
		rv = rs_fa_su_slow(regs, rv);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_sys_tbl[2] = {
rs_hook_sys_faccessat,
rs_hook_sys_faccessat2,
};

static bool rs_kptr_write_slot(void **slot, void *expected, void *next_fn)
{
	u64 *p_kimg;
	u64 pa;
	unsigned long pfn;
	struct page *pg;
	void *rw;
	void **rw_slot;

	if (!slot || rs_resolve_kln() < 0)
		return false;
	p_kimg = (u64 *)rs_call_kln("kimage_voffset");
	if (!p_kimg) {
		pr_info("rs_vfs: kptr_write fallback (no kimage_voffset)\n");
		return false;
	}
	pa = (u64)(unsigned long)slot - READ_ONCE(*p_kimg);
	pfn = (unsigned long)(pa >> PAGE_SHIFT);
	if (!pfn_valid(pfn)) {
		pr_info("rs_vfs: kptr_write fallback (invalid pfn=%lx)\n", pfn);
		return false;
	}
	pg = pfn_to_page(pfn);
	rw = vmap(&pg, 1, VM_MAP, PAGE_KERNEL);
	if (!rw) {
		pr_info("rs_vfs: kptr_write fallback (vmap failed)\n");
		return false;
	}
	rw_slot = (void **)((char *)rw + offset_in_page(slot));
	if (READ_ONCE(*rw_slot) != expected) {
		pr_info("rs_vfs: kptr_write fallback (rw_slot mismatch %px != %px)\n",
			READ_ONCE(*rw_slot), expected);
		vunmap(rw);
		return false;
	}
	WRITE_ONCE(*rw_slot, next_fn);
	dsb(ishst);
	vunmap(rw);
	return READ_ONCE(*slot) == next_fn;
}

static inline bool rs_sct_write_slot(rs_syscall_fn *slot, rs_syscall_fn expected, rs_syscall_fn next_fn)
{
	return rs_kptr_write_slot((void **)slot, (void *)expected, (void *)next_fn);
}

static bool rs_try_install_sct_fa_hook(void)
{
rs_syscall_fn *sct;
rs_syscall_fn cur = NULL;

if (rs_resolve_kln() < 0)
return false;
sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
orig_sys_fa = (rs_syscall_fn)rs_call_kln("__arm64_sys_faccessat");
if (!sct || !orig_sys_fa) {
pr_info("rs_vfs: sct_fa fallback (missing sym)\n");
return false;
}
if (copy_from_kernel_nofault(&cur, &sct[__NR_faccessat], sizeof(cur)) != 0 ||
    cur != orig_sys_fa) {
pr_info("rs_vfs: sct_fa fallback (sct[%d]=%px != %px)\n",
__NR_faccessat, cur, orig_sys_fa);
return false;
}
#ifdef RS_HAVE_KCFI
{
u32 k_cfi = 0, m_cfi = 0;

if (copy_from_kernel_nofault(&k_cfi, (const char *)orig_sys_fa - 4, 4) != 0)
return false;
m_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_sys_tbl[0]) - 4);
if (k_cfi != m_cfi) {
pr_info("rs_vfs: sct_fa fallback (cfi mismatch %08x != %08x)\n", k_cfi, m_cfi);
return false;
}
}
#endif
if (!sct_fa_active && (READ_ONCE(sct_mask) & RS_SCT_FA)) {
		if (rs_sct_write_slot(&sct[__NR_faccessat], orig_sys_fa, rs_hook_sys_faccessat)) {
			g_sct_fa_slot = &sct[__NR_faccessat];
			sct_fa_active = true;
			pr_info("rs_vfs: sct_fa active! slot=%px orig=%px hook=%px\n",
				g_sct_fa_slot, orig_sys_fa, rs_hook_sys_faccessat);
		}
	}

orig_sys_fa2 = (rs_syscall_fn)rs_call_kln("__arm64_sys_faccessat2");
if (orig_sys_fa2) {
rs_syscall_fn cur2 = NULL;

if (copy_from_kernel_nofault(&cur2, &sct[__NR_faccessat2], sizeof(cur2)) == 0 &&
    cur2 == orig_sys_fa2) {
bool cfi_ok = true;
#ifdef RS_HAVE_KCFI
u32 k_cfi2 = 0, m_cfi2 = 0;

if (copy_from_kernel_nofault(&k_cfi2, (const char *)orig_sys_fa2 - 4, 4) != 0)
cfi_ok = false;
else {
m_cfi2 = *(const u32 *)((const char *)READ_ONCE(rs_cfi_sys_tbl[1]) - 4);
if (k_cfi2 != m_cfi2)
cfi_ok = false;
}
#endif
if (!sct_fa2_active && (READ_ONCE(sct_mask) & RS_SCT_FA2) && cfi_ok &&
			    rs_sct_write_slot(&sct[__NR_faccessat2], orig_sys_fa2, rs_hook_sys_faccessat2)) {
g_sct_fa2_slot = &sct[__NR_faccessat2];
sct_fa2_active = true;
pr_info("rs_vfs: sct_fa2 active! slot=%px orig=%px hook=%px\n",
g_sct_fa2_slot, orig_sys_fa2, rs_hook_sys_faccessat2);
}
}
}
return true;
}
static __always_inline long rs_hook_sys_prio_inline(
const struct pt_regs *regs, rs_syscall_fn orig_fn, int want_which)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (likely(regs && ((int)regs->regs[0] != want_which || (s32)regs->regs[1] <= 0))) {
rv = orig_fn(regs);
rs_inflight_exit(inf);
return rv;
}
if (regs && in_task() && current->mm) {
const struct rs_hide_uid_cfg *h_cfg = rcu_dereference_raw(g_hide_uid_cfg);

if (h_cfg && h_cfg->uid_count > 0) {
u32 caller = from_kuid(&init_user_ns, current_uid());
s32 who = (s32)regs->regs[1];

if ((caller % 100000U) >= 10000U && (u32)who != caller &&
    !rs_uid_in_hide_cfg(h_cfg, caller) &&
    rs_uid_in_hide_cfg(h_cfg, (u32)who)) {
const struct rs_su_cfg *su_cfg = rcu_dereference_raw(g_su_cfg);
bool is_su = false;
u16 i;

if (su_cfg) {
for (i = 0; i < su_cfg->uid_count; i++) {
if (su_cfg->uids[i] == caller) {
is_su = true;
break;
}
}
}
if (!is_su) {
atomic_inc(&hit_hide_uid);
rs_inflight_exit(inf);
return -ESRCH;
}
}
}
}
rv = orig_fn(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_getpriority(const struct pt_regs *regs)
{
return rs_hook_sys_prio_inline(regs, orig_sys_gp, RS_PRIO_USER);
}

static __maybe_unused noinline long rs_hook_sys_setpriority(const struct pt_regs *regs)
{
return rs_hook_sys_prio_inline(regs, orig_sys_sp, RS_PRIO_USER);
}

static __maybe_unused noinline long rs_hook_sys_ioprio_get(const struct pt_regs *regs)
{
return rs_hook_sys_prio_inline(regs, orig_sys_io, RS_IOPRIO_WHO_USER);
}

static __maybe_unused rs_syscall_fn rs_cfi_prio_tbl[3] = {
	rs_hook_sys_getpriority,
	rs_hook_sys_setpriority,
	rs_hook_sys_ioprio_get,
};

#if defined(__aarch64__) && defined(__clang__)
#define RS_HAVE_PRIO_STUB 1

#ifdef RS_HAVE_KCFI
static void rs_cfi_void_probe(void) {}
static void (*rs_cfi_void_tbl[1])(void) = { rs_cfi_void_probe };
#endif

static void rs_resolve_sync_rcu_tasks(void)
{
	void (*fn)(void);

	if (g_sync_tasks_probed)
		return;
	g_sync_tasks_probed = true;
	if (rs_resolve_kln() < 0)
		return;
	fn = (void (*)(void))rs_call_kln("synchronize_rcu_tasks");
	if (!fn) {
		pr_info("rs_vfs: synchronize_rcu_tasks missing, prio fast stub disabled\n");
		return;
	}
#ifdef RS_HAVE_KCFI
	{
		u32 k_cfi = 0, m_cfi = 0;

		if (copy_from_kernel_nofault(&k_cfi, (const char *)fn - 4, 4) != 0)
			return;
		m_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_void_tbl[0]) - 4);
		if (k_cfi != m_cfi) {
			pr_info("rs_vfs: sync_rcu_tasks cfi mismatch k=%08x m=%08x\n", k_cfi, m_cfi);
			return;
		}
	}
#endif
	p_sync_rcu_tasks = fn;
}

static void rs_call_sync_rcu_tasks(void)
{
	if (p_sync_rcu_tasks)
		p_sync_rcu_tasks();
}

extern __attribute__((visibility("hidden"))) long rs_hook_sys_getpriority_slow(const struct pt_regs *regs);
extern __attribute__((visibility("hidden"))) long rs_hook_sys_setpriority_slow(const struct pt_regs *regs);
extern __attribute__((visibility("hidden"))) long rs_hook_sys_ioprio_get_slow(const struct pt_regs *regs);

__attribute__((used, visibility("hidden"))) noinline
long rs_hook_sys_getpriority_slow(const struct pt_regs *regs)
{
	return rs_hook_sys_prio_inline(regs, orig_sys_gp, RS_PRIO_USER);
}

__attribute__((used, visibility("hidden"))) noinline
long rs_hook_sys_setpriority_slow(const struct pt_regs *regs)
{
	return rs_hook_sys_prio_inline(regs, orig_sys_sp, RS_PRIO_USER);
}

__attribute__((used, visibility("hidden"))) noinline
long rs_hook_sys_ioprio_get_slow(const struct pt_regs *regs)
{
	return rs_hook_sys_prio_inline(regs, orig_sys_io, RS_IOPRIO_WHO_USER);
}

__attribute__((naked)) noinline
static long rs_stub_sys_getpriority(const struct pt_regs *regs)
{
	asm volatile(
		"bti c\n"
		"cbz x0, 1f\n"
		"ldr w9, [x0, #0]\n"
		"cmp w9, #2\n"
		"b.ne 1f\n"
		"ldr w10, [x0, #8]\n"
		"cmp w10, #0\n"
		"b.le 1f\n"
		"b rs_hook_sys_getpriority_slow\n"
		"1:\n"
		"adrp x16, orig_sys_gp\n"
		"ldr x16, [x16, #:lo12:orig_sys_gp]\n"
		"br x16\n"
	);
}

__attribute__((naked)) noinline
static long rs_stub_sys_setpriority(const struct pt_regs *regs)
{
	asm volatile(
		"bti c\n"
		"cbz x0, 1f\n"
		"ldr w9, [x0, #0]\n"
		"cmp w9, #2\n"
		"b.ne 1f\n"
		"ldr w10, [x0, #8]\n"
		"cmp w10, #0\n"
		"b.le 1f\n"
		"b rs_hook_sys_setpriority_slow\n"
		"1:\n"
		"adrp x16, orig_sys_sp\n"
		"ldr x16, [x16, #:lo12:orig_sys_sp]\n"
		"br x16\n"
	);
}

__attribute__((naked)) noinline
static long rs_stub_sys_ioprio_get(const struct pt_regs *regs)
{
	asm volatile(
		"bti c\n"
		"cbz x0, 1f\n"
		"ldr w9, [x0, #0]\n"
		"cmp w9, #3\n"
		"b.ne 1f\n"
		"ldr w10, [x0, #8]\n"
		"cmp w10, #0\n"
		"b.le 1f\n"
		"b rs_hook_sys_ioprio_get_slow\n"
		"1:\n"
		"adrp x16, orig_sys_io\n"
		"ldr x16, [x16, #:lo12:orig_sys_io]\n"
		"br x16\n"
	);
}

static __maybe_unused rs_syscall_fn rs_cfi_stub_tbl[3] = {
	rs_stub_sys_getpriority,
	rs_stub_sys_setpriority,
	rs_stub_sys_ioprio_get,
};
#else
static inline void rs_resolve_sync_rcu_tasks(void) {}
static inline void rs_call_sync_rcu_tasks(void) {}
#endif

static bool rs_install_one_sct(rs_syscall_fn *sct, int nr, const char *sym,
			       rs_syscall_fn hook_fn, rs_syscall_fn cfi_ref,
			       rs_syscall_fn *orig_out, rs_syscall_fn **slot_out)
{
	rs_syscall_fn orig_fn, cur = NULL;

	orig_fn = (rs_syscall_fn)rs_call_kln(sym);
	if (!orig_fn)
		return false;
	if (copy_from_kernel_nofault(&cur, &sct[nr], sizeof(cur)) != 0 || cur != orig_fn) {
		pr_info("rs_vfs: sct[%d] %s slot mismatch cur=%px orig=%px\n", nr, sym, cur, orig_fn);
		return false;
	}
#ifdef RS_HAVE_KCFI
	{
		u32 k_cfi = 0, m_cfi = 0;

		if (copy_from_kernel_nofault(&k_cfi, (const char *)orig_fn - 4, 4) != 0)
			return false;
		m_cfi = *(const u32 *)((const char *)cfi_ref - 4);
		if (k_cfi != m_cfi) {
			pr_info("rs_vfs: sct[%d] %s cfi mismatch k=%08x m=%08x\n", nr, sym, k_cfi, m_cfi);
			return false;
		}
	}
#endif
	if (orig_out) {
		WRITE_ONCE(*orig_out, orig_fn);
		smp_wmb();
	}
	if (!rs_sct_write_slot(&sct[nr], orig_fn, hook_fn))
		return false;
	*slot_out = &sct[nr];
	return true;
}

static __maybe_unused noinline int rs_fill_su_kstat(const char *target, unsigned int kflags, struct kstat *ks)
{
	struct path kp;
	int err;

	if (!target || target[0] != '/')
		return -ENOENT;
	if (!p_kern_path || !p_path_put || !p_vfs_getattr_nosec) {
		if (rs_resolve_fs_syms() < 0 || !p_kern_path || !p_path_put || !p_vfs_getattr_nosec)
			return -ENOENT;
	}
	err = rs_call_kern_path(target, kflags, &kp);
	if (err != 0)
		return err;
	err = rs_call_vfs_getattr_nosec(&kp, ks, STATX_BASIC_STATS | STATX_BTIME,
					AT_STATX_SYNC_AS_STAT);
	rs_call_path_put(&kp);
	return err;
}

static __maybe_unused noinline long rs_nfa_su_slow(const struct pt_regs *regs, long rv)
{
void __user *ustat = (void __user *)regs->regs[2];
int dfd, flags;
const char __user *upath;
u32 uid;
const char *tgt;

if (likely(!ustat || !rs_su_or_root_may_apply()))
return rv;
dfd = (int)regs->regs[0];
upath = (const char __user *)regs->regs[1];
flags = (int)regs->regs[3];
uid = from_kuid(&init_user_ns, current_uid());
tgt = rs_resolve_su_rp_target_user(dfd, upath, uid == 0);
if (tgt) {
struct kstat ks;
struct stat st;

if (rs_fill_su_kstat(tgt, (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &ks) == 0) {
memset(&st, 0, sizeof(st));
st.st_dev = (unsigned long)new_encode_dev(ks.dev);
st.st_ino = (unsigned long)ks.ino;
st.st_mode = ks.mode;
st.st_nlink = ks.nlink;
st.st_uid = __kuid_val(ks.uid);
st.st_gid = __kgid_val(ks.gid);
st.st_rdev = (unsigned long)new_encode_dev(ks.rdev);
st.st_size = ks.size;
st.st_blksize = (int)ks.blksize;
st.st_blocks = ks.blocks;
st.st_atime = (long)ks.atime.tv_sec;
st.st_atime_nsec = (unsigned long)ks.atime.tv_nsec;
st.st_mtime = (long)ks.mtime.tv_sec;
st.st_mtime_nsec = (unsigned long)ks.mtime.tv_nsec;
st.st_ctime = (long)ks.ctime.tv_sec;
st.st_ctime_nsec = (unsigned long)ks.ctime.tv_nsec;
if (access_ok(ustat, sizeof(st)) &&
    copy_to_user(ustat, &st, sizeof(st)) == 0) {
atomic_inc(&hit_su);
return 0;
}
}
}
return rv;
}

static __maybe_unused noinline long rs_stx_su_slow(const struct pt_regs *regs, long rv)
{
void __user *ustx = (void __user *)regs->regs[4];
int dfd, flags;
const char __user *upath;
u32 uid;
const char *tgt;

if (likely(!ustx || !rs_su_or_root_may_apply()))
return rv;
dfd = (int)regs->regs[0];
upath = (const char __user *)regs->regs[1];
flags = (int)regs->regs[2];
uid = from_kuid(&init_user_ns, current_uid());
tgt = rs_resolve_su_rp_target_user(dfd, upath, uid == 0);
if (tgt) {
struct kstat ks;
struct statx stx;

if (rs_fill_su_kstat(tgt, (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &ks) == 0) {
memset(&stx, 0, sizeof(stx));
stx.stx_mask = ks.result_mask;
stx.stx_blksize = ks.blksize;
stx.stx_nlink = ks.nlink;
stx.stx_uid = __kuid_val(ks.uid);
stx.stx_gid = __kgid_val(ks.gid);
stx.stx_mode = ks.mode;
stx.stx_ino = ks.ino;
stx.stx_size = ks.size;
stx.stx_blocks = ks.blocks;
stx.stx_atime.tv_sec = ks.atime.tv_sec;
stx.stx_atime.tv_nsec = (u32)ks.atime.tv_nsec;
stx.stx_ctime.tv_sec = ks.ctime.tv_sec;
stx.stx_ctime.tv_nsec = (u32)ks.ctime.tv_nsec;
stx.stx_mtime.tv_sec = ks.mtime.tv_sec;
stx.stx_mtime.tv_nsec = (u32)ks.mtime.tv_nsec;
if (ks.result_mask & STATX_BTIME) {
stx.stx_btime.tv_sec = ks.btime.tv_sec;
stx.stx_btime.tv_nsec = (u32)ks.btime.tv_nsec;
}
stx.stx_rdev_major = MAJOR(ks.rdev);
stx.stx_rdev_minor = MINOR(ks.rdev);
stx.stx_dev_major = MAJOR(ks.dev);
stx.stx_dev_minor = MINOR(ks.dev);
if (access_ok(ustx, sizeof(stx)) &&
    copy_to_user(ustx, &stx, sizeof(stx)) == 0) {
atomic_inc(&hit_su);
return 0;
}
}
}
return rv;
}

static const struct rs_kstat_entry *rs_kstat_lookup(u64 enc_dev, u64 ino);

static inline bool rs_apply_kstat_to_stat(struct stat *st)
{
	const struct rs_kstat_entry *ks = rs_kstat_lookup((u64)st->st_dev, (u64)st->st_ino);

	if (!ks)
		return false;
	st->st_dev = (unsigned long)new_encode_dev((dev_t)ks->spoof_dev);
	st->st_ino = (unsigned long)ks->spoof_ino;
	st->st_uid = ks->spoof_uid;
	st->st_gid = ks->spoof_gid;
	if (ks->blksize)
		st->st_blksize = (int)ks->blksize;
	st->st_atime = (long)ks->atime.tv_sec;
	st->st_atime_nsec = (unsigned long)ks->atime.tv_nsec;
	st->st_mtime = (long)ks->mtime.tv_sec;
	st->st_mtime_nsec = (unsigned long)ks->mtime.tv_nsec;
	st->st_ctime = (long)ks->ctime.tv_sec;
	st->st_ctime_nsec = (unsigned long)ks->ctime.tv_nsec;
	return true;
}

static inline bool rs_apply_kstat_to_statx(struct statx *stx)
{
	u64 cur_dev = (u64)new_encode_dev(MKDEV(stx->stx_dev_major, stx->stx_dev_minor));
	const struct rs_kstat_entry *ks = rs_kstat_lookup(cur_dev, stx->stx_ino);

	if (!ks)
		return false;
	stx->stx_dev_major = MAJOR((dev_t)ks->spoof_dev);
	stx->stx_dev_minor = MINOR((dev_t)ks->spoof_dev);
	stx->stx_ino = ks->spoof_ino;
	stx->stx_uid = ks->spoof_uid;
	stx->stx_gid = ks->spoof_gid;
	if (ks->blksize)
		stx->stx_blksize = ks->blksize;
	stx->stx_atime.tv_sec = ks->atime.tv_sec;
	stx->stx_atime.tv_nsec = (u32)ks->atime.tv_nsec;
	stx->stx_mtime.tv_sec = ks->mtime.tv_sec;
	stx->stx_mtime.tv_nsec = (u32)ks->mtime.tv_nsec;
	stx->stx_ctime.tv_sec = ks->ctime.tv_sec;
	stx->stx_ctime.tv_nsec = (u32)ks->ctime.tv_nsec;
	if (ks->has_btime) {
		stx->stx_btime.tv_sec = ks->btime.tv_sec;
		stx->stx_btime.tv_nsec = (u32)ks->btime.tv_nsec;
	}
	return true;
}

static __maybe_unused noinline void rs_nfa_kstat_cold(const struct pt_regs *regs)
{
	void __user *ubuf;
	struct stat st;

	if (unlikely(!in_task() || !current->mm))
		return;
	ubuf = (void __user *)regs->regs[2];
	if (!ubuf || !access_ok(ubuf, sizeof(st)))
		return;
	if (copy_from_user(&st, ubuf, sizeof(st)) != 0)
		return;
	if (!rs_apply_kstat_to_stat(&st))
		return;
	if (copy_to_user(ubuf, &st, sizeof(st)) == 0)
		atomic_inc(&hit_kstat);
}

static const struct rs_mount_hide *rs_match_mount_hide(const char *path, size_t plen);

#define RS_MNT_OFF_INVALID (-999999)
static int g_mnt_id_off = RS_MNT_OFF_INVALID;


static void rs_probe_mnt_id_offset(void)
{
struct file *f;
char *buf, *lp, *line;
loff_t pos = 0;
ssize_t n;
struct path kps[4];
int ids[4];
int cnt = 0, i, off;

if (g_mnt_id_off != RS_MNT_OFF_INVALID)
return;
if (!p_filp_open || !p_filp_close || !p_kernel_read || !p_kern_path || !p_path_put)
return;
f = rs_call_filp_open("/proc/self/mountinfo", O_RDONLY, 0);
if (IS_ERR(f))
return;
buf = vzalloc(65536 + 1);
if (!buf) {
rs_call_filp_close(f, NULL);
return;
}
n = rs_call_kernel_read(f, buf, 65536, &pos);
rs_call_filp_close(f, NULL);
if (n <= 0) {
vfree(buf);
return;
}
buf[n] = '\0';

lp = buf;
while ((line = strsep(&lp, "\n")) != NULL && cnt < 3) {
char *q = line, *cols[5];
int ci = 0;
u32 mid = 0;
bool dup = false;

while (ci < 5) {
while (*q == ' ') q++;
if (!*q) break;
cols[ci++] = q;
while (*q && *q != ' ') q++;
if (*q) *q++ = '\0';
}
if (ci < 5 || cols[4][0] != '/')
continue;
if (kstrtou32(cols[0], 10, &mid) != 0 || mid == 0 || mid > 0x7fffffffU)
continue;
for (i = 0; i < cnt; i++) {
if (ids[i] == (int)mid) { dup = true; break; }
}
if (dup)
continue;
if (rs_call_kern_path(cols[4], LOOKUP_FOLLOW, &kps[cnt]) == 0) {
bool same_mnt = false;

for (i = 0; i < cnt; i++) {
if (kps[i].mnt == kps[cnt].mnt) { same_mnt = true; break; }
}
if (same_mnt) {
rs_call_path_put(&kps[cnt]);
continue;
}
ids[cnt] = (int)mid;
cnt++;
}
}
vfree(buf);

if (cnt == 3) {
for (off = -256; off <= 384; off += 4) {
int v0 = 0, v1 = 0, v2 = 0;

if (copy_from_kernel_nofault(&v0, (const char *)kps[0].mnt + off, sizeof(v0)) != 0 ||
    copy_from_kernel_nofault(&v1, (const char *)kps[1].mnt + off, sizeof(v1)) != 0 ||
    copy_from_kernel_nofault(&v2, (const char *)kps[2].mnt + off, sizeof(v2)) != 0)
continue;
if (v0 == ids[0] && v1 == ids[1] && v2 == ids[2]) {
g_mnt_id_off = off;
pr_info("rs_vfs: mnt_id_off=%d (verified %d,%d,%d)\n",
off, ids[0], ids[1], ids[2]);
break;
}
}
}
for (i = 0; i < cnt; i++)
rs_call_path_put(&kps[i]);
}

static bool rs_resolve_live_visible_mnt_id(const char *abs_path, u32 req_mask, u64 *out_mnt_id)
{
char probe[RS_VFS_MAX_PATH];
size_t plen;
int guard = 0;

if (!abs_path || abs_path[0] != '/' ||
    !p_kern_path || !p_path_put || !p_vfs_getattr_nosec)
return false;
strscpy(probe, abs_path, sizeof(probe));
while (guard++ < 24) {
struct path kp;

plen = strlen(probe);
if (!rs_match_mount_hide(probe, plen) &&
    rs_call_kern_path(probe, LOOKUP_FOLLOW, &kp) == 0) {
bool is_ovl = (kp.dentry && kp.dentry->d_sb &&
       kp.dentry->d_sb->s_magic == OVERLAYFS_SUPER_MAGIC);
bool hidden_ovl = false;

if (is_ovl && p_d_path) {
char pbuf[RS_VFS_MAX_PATH];
char *dp = rs_call_d_path(&kp, pbuf, sizeof(pbuf));

if (!IS_ERR_OR_NULL(dp) && dp[0] == '/' &&
    rs_match_mount_hide(dp, strlen(dp)))
hidden_ovl = true;
}
if (!hidden_ovl) {
if (req_mask == STATX_MNT_ID && g_mnt_id_off != RS_MNT_OFF_INVALID) {
int mid = 0;

if (copy_from_kernel_nofault(&mid, (const char *)kp.mnt + g_mnt_id_off, sizeof(mid)) == 0 &&
    mid > 0) {
rs_call_path_put(&kp);
*out_mnt_id = (u64)(u32)mid;
return true;
}
} else {
struct kstat pks;

memset(&pks, 0, sizeof(pks));
if (rs_call_vfs_getattr_nosec(&kp, &pks, req_mask, 0) == 0 &&
    (pks.result_mask & req_mask) && pks.mnt_id != 0) {
rs_call_path_put(&kp);
*out_mnt_id = pks.mnt_id;
return true;
}
}
}
rs_call_path_put(&kp);
}
if (plen <= 1)
break;
{
char *sl = strrchr(probe, '/');

if (!sl)
break;
if (sl == probe)
probe[1] = '\0';
else
*sl = '\0';
}
}
return false;
}

static bool rs_resolve_live_parent_mnt_id(const struct pt_regs *regs,
					  u32 req_mask, u64 *out_mnt_id)
{
	int dfd = (int)regs->regs[0];
	const char __user *upath = (const char __user *)regs->regs[1];
	int flags = (int)regs->regs[2];
	char raw[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH];
	char pbuf[RS_VFS_MAX_PATH];
	const struct rs_mount_hide *mh;
	struct path kp, pkp;
	struct kstat pks;
	const char *dp;
	size_t plen;
	int guard = 0;

	if (!p_kern_path || !p_path_put || !p_vfs_getattr_nosec || !p_d_path)
		return false;
	if ((flags & AT_EMPTY_PATH) && upath) {
		char c0 = 1;

		if (get_user(c0, upath) != 0)
			return false;
		if (c0 == '\0') {
			dp = rs_resolve_dfd_dir(dfd, pbuf, sizeof(pbuf));
			if (!dp)
				return false;
			strscpy(norm, dp, sizeof(norm));
			goto have_path;
		}
	}
	if (!upath)
		return false;
	if (strncpy_from_user(raw, upath, sizeof(raw) - 1) <= 0)
		return false;
	raw[sizeof(raw) - 1] = '\0';
	if (rs_resolve_fn_norm(dfd, raw, norm, sizeof(norm)) == 0)
		return false;
have_path:
	if (rs_call_kern_path(norm, (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &kp) != 0)
		return false;
	if (!kp.dentry || !kp.dentry->d_sb ||
	    kp.dentry->d_sb->s_magic != OVERLAYFS_SUPER_MAGIC) {
		rs_call_path_put(&kp);
		return false;
	}
	dp = rs_call_d_path(&kp, pbuf, sizeof(pbuf));
	rs_call_path_put(&kp);
	if (IS_ERR_OR_NULL(dp) || dp[0] != '/')
		return false;
	mh = rs_match_mount_hide(dp, strlen(dp));
	if (!mh)
		return false;
	strscpy(norm, mh->path, sizeof(norm));
	while (guard++ < 16) {
		char *sl = strrchr(norm, '/');

		if (!sl)
			return false;
		if (sl == norm)
			norm[1] = '\0';
		else
			*sl = '\0';
		plen = strlen(norm);
		if (!rs_match_mount_hide(norm, plen))
			break;
		if (plen <= 1)
			break;
	}
	if (rs_call_kern_path(norm, LOOKUP_FOLLOW, &pkp) != 0)
		return false;
	memset(&pks, 0, sizeof(pks));
	if (rs_call_vfs_getattr_nosec(&pkp, &pks, req_mask, 0) != 0) {
		rs_call_path_put(&pkp);
		return false;
	}
	rs_call_path_put(&pkp);
	if (!(pks.result_mask & req_mask) || pks.mnt_id == 0)
		return false;
	*out_mnt_id = pks.mnt_id;
	return true;
}

static __maybe_unused noinline void rs_stx_spoof_cold(const struct pt_regs *regs)
{
void __user *ubuf;
struct statx stx;
bool dirty = false;
u32 orig_dev_major;
u64 orig_cur_dev;
u64 orig_cur_ino;

if (unlikely(!in_task() || !current->mm))
return;
ubuf = (void __user *)regs->regs[4];
if (!ubuf || !access_ok(ubuf, sizeof(stx)))
return;
if (copy_from_user(&stx, ubuf, sizeof(stx)) != 0)
return;
orig_dev_major = stx.stx_dev_major;
orig_cur_dev = (u64)new_encode_dev(MKDEV(stx.stx_dev_major, stx.stx_dev_minor));
orig_cur_ino = stx.stx_ino;

if (READ_ONCE(spoof_stat) && g_kstat_count > 0 && rs_apply_kstat_to_statx(&stx)) {
dirty = true;
#ifdef STATX_MNT_ID
if (stx.stx_mask & (STATX_MNT_ID | STATX_MNT_ID_UNIQUE)) {
const struct rs_kstat_entry *ks = rs_kstat_lookup(orig_cur_dev, orig_cur_ino);

if (ks && ks->orig_src_len > 0) {
u32 req = (stx.stx_mask & STATX_MNT_ID_UNIQUE) ? STATX_MNT_ID_UNIQUE : STATX_MNT_ID;
void *cur_ns = (current->nsproxy) ? (void *)current->nsproxy->mnt_ns : NULL;
u64 live_mid = 0;

if (req == STATX_MNT_ID && cur_ns &&
    READ_ONCE(ks->cached_mnt_ns) == cur_ns) {
smp_rmb();
live_mid = (u64)READ_ONCE(ks->cached_mnt_id);
}
if (live_mid) {
stx.stx_mnt_id = live_mid;
} else if (rs_resolve_live_visible_mnt_id(ks->orig_src, req, &live_mid)) {
stx.stx_mnt_id = live_mid;
if (req == STATX_MNT_ID && cur_ns && live_mid > 0) {
struct rs_kstat_entry *wks = (struct rs_kstat_entry *)ks;
WRITE_ONCE(wks->cached_mnt_id, (u32)live_mid);
smp_wmb();
WRITE_ONCE(wks->cached_mnt_ns, cur_ns);
}
}
}
}
#endif
}

#ifdef STATX_MNT_ID
if (READ_ONCE(hide_mounts) && g_mount_hide_count > 0 && g_mount_hides &&
    orig_dev_major == 0 &&
    (stx.stx_mask & (STATX_MNT_ID | STATX_MNT_ID_UNIQUE))) {
u32 req = (stx.stx_mask & STATX_MNT_ID_UNIQUE) ? STATX_MNT_ID_UNIQUE : STATX_MNT_ID;
u64 live_mid = 0;

if (rs_resolve_live_parent_mnt_id(regs, req, &live_mid)) {
stx.stx_mnt_id = live_mid;
dirty = true;
}
}
#endif

	if (dirty && copy_to_user(ubuf, &stx, sizeof(stx)) == 0)
		atomic_inc(&hit_kstat);
}

static __maybe_unused noinline long rs_hook_sys_newfstatat(const struct pt_regs *regs)
{
atomic_long_t *inf;
long rv;

inf = rs_inflight_enter();
if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0],
     (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = 0;
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;
		rv = rs_vfs_nfa_cold(regs, &h);
		if (h) { rs_inflight_exit(inf); return rv; }
	}
	rv = orig_sys_nfa(regs);
	if (unlikely(rv == 0 && regs && READ_ONCE(spoof_stat) && g_kstat_count > 0))
		rs_nfa_kstat_cold(regs);
	else if (unlikely(rv == -ENOENT && regs && rs_su_or_root_may_apply()))
		rv = rs_nfa_su_slow(regs, rv);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_statx(const struct pt_regs *regs)
{
atomic_long_t *inf;
long rv;

inf = rs_inflight_enter();
if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0],
     (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = 0;
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;
		rv = rs_vfs_stx_cold(regs, &h);
		if (h) { rs_inflight_exit(inf); return rv; }
	}
	rv = orig_sys_stx(regs);
	if (unlikely(rv == 0 && regs &&
		     ((READ_ONCE(spoof_stat) && g_kstat_count > 0) ||
		      (READ_ONCE(hide_mounts) && g_mount_hide_count > 0))))
		rs_stx_spoof_cold(regs);
	else if (unlikely(rv == -ENOENT && regs && rs_su_or_root_may_apply()))
		rv = rs_stx_su_slow(regs, rv);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline void rs_fstat_kstat_cold(const struct pt_regs *regs)
{
	void __user *ubuf;
	struct stat st;

	if (unlikely(!in_task() || !current->mm))
		return;
	ubuf = (void __user *)regs->regs[1];
	if (!ubuf || !access_ok(ubuf, sizeof(st)))
		return;
	if (copy_from_user(&st, ubuf, sizeof(st)) != 0)
		return;
	if (!rs_apply_kstat_to_stat(&st))
		return;
	if (copy_to_user(ubuf, &st, sizeof(st)) == 0)
		atomic_inc(&hit_kstat);
}

static __maybe_unused noinline long rs_hook_sys_fstat(const struct pt_regs *regs)
{
	atomic_long_t *inf;
	long rv;

	inf = rs_inflight_enter();
	rv = orig_sys_fstat(regs);
	if (unlikely(rv == 0 && regs && READ_ONCE(spoof_stat) && g_kstat_count > 0))
		rs_fstat_kstat_cold(regs);
	rs_inflight_exit(inf);
	return rv;
}

struct rs_open_how_min {
	u64 flags;
	u64 mode;
	u64 resolve;
};

static __maybe_unused noinline const struct rs_vfs_rule *
rs_vfs_match_long_rule_user(int dfd, const char __user *upath, bool *is_remove_out)
{
	char *lbuf, *full = NULL;
	char dir_buf[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH];
	const struct rs_vfs_rule *ret = NULL;
	long copied;
	size_t nlen;

	*is_remove_out = false;
	lbuf = kvmalloc(PATH_MAX, GFP_KERNEL);
	if (!lbuf)
		return NULL;
	copied = strncpy_from_user(lbuf, upath, PATH_MAX - 1);
	if (copied <= 0)
		goto out;
	if (copied >= PATH_MAX)
		copied = PATH_MAX - 1;
	lbuf[copied] = '\0';

	if (lbuf[0] == '/') {
		nlen = rs_normalize_abs_path(lbuf, norm, sizeof(norm));
	} else {
		const char *dir = rs_resolve_dfd_dir(dfd, dir_buf, sizeof(dir_buf));
		size_t dlen;

		if (!dir)
			goto out;
		dlen = strnlen(dir, sizeof(dir_buf));
		if (dlen == 0 || dlen + 1 + (size_t)copied >= PATH_MAX)
			goto out;
		full = kvmalloc(PATH_MAX, GFP_KERNEL);
		if (!full)
			goto out;
		memcpy(full, dir, dlen);
		if (dlen == 1 && dir[0] == '/') {
			memcpy(full + 1, lbuf, (size_t)copied + 1);
		} else {
			full[dlen] = '/';
			memcpy(full + dlen + 1, lbuf, (size_t)copied + 1);
		}
		nlen = rs_normalize_abs_path(full, norm, sizeof(norm));
	}
	if (nlen > 0)
		ret = rs_vfs_lookup_rule_norm(norm, nlen, is_remove_out);
out:
	kvfree(full);
	kvfree(lbuf);
	return ret;
}

static __maybe_unused noinline const struct rs_vfs_rule *
rs_vfs_match_rule_user(int dfd, const char __user *upath, bool *is_remove_out)
{
	char raw[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH];
	long copied;
	size_t nlen;

	*is_remove_out = false;
	if (!upath || !in_task() || !current->mm)
		return NULL;
	copied = strncpy_from_user(raw, upath, sizeof(raw) - 1);
	if (copied <= 0)
		return NULL;
	if (unlikely(copied >= (long)sizeof(raw) - 1))
		return rs_vfs_match_long_rule_user(dfd, upath, is_remove_out);
	raw[copied] = '\0';
	nlen = rs_resolve_fn_norm(dfd, raw, norm, sizeof(norm));
	if (nlen == 0)
		return NULL;
	return rs_vfs_lookup_rule_norm(norm, nlen, is_remove_out);
}

static __maybe_unused inline const char *rs_vfs_match_user(int dfd, const char __user *upath,
							    bool *is_remove_out)
{
	const struct rs_vfs_rule *r = rs_vfs_match_rule_user(dfd, upath, is_remove_out);

	return r ? rs_rule_dst(r) : NULL;
}

static __maybe_unused noinline long rs_vfs_fa_cold(const struct pt_regs *regs, bool *handled)
{
	int dfd = (int)regs->regs[0];
	const char __user *upath = (const char __user *)regs->regs[1];
	int mode = (int)regs->regs[2];
	bool is_rm = false;
	const char *dst;
	struct kstat ks;

	*handled = false;
	dst = rs_vfs_match_user(dfd, upath, &is_rm);
	if (is_rm) {
		*handled = true;
		atomic_inc(&hit_lookup);
		return -ENOENT;
	}
	if (!dst)
		return 0;
	*handled = true;
	atomic_inc(&hit_lookup);
	{
		int kerr = rs_fill_su_kstat(dst, LOOKUP_FOLLOW, &ks);
		if (kerr != 0)
			return kerr;
	}
	if (mode == 0)
		return 0;
	if ((mode & 2) && !uid_eq(current_fsuid(), GLOBAL_ROOT_UID))
		return -EACCES;
	if ((mode & 1) && !(ks.mode & 0111))
		return -EACCES;
	if ((mode & 4) && !(ks.mode & 0444) && !uid_eq(current_fsuid(), GLOBAL_ROOT_UID))
		return -EACCES;
	return 0;
}

static __maybe_unused noinline long rs_vfs_open_do(int dfd, const char __user *upath,
						   int flags, umode_t mode, bool *handled)
{
	bool is_rm = false;
	const char *dst;
	struct file *f;
	int fd;

	*handled = false;
	dst = rs_vfs_match_user(dfd, upath, &is_rm);
	if (is_rm) {
		*handled = true;
		atomic_inc(&hit_open);
		return -ENOENT;
	}
	if (!dst)
		return 0;
	if (flags & (O_CREAT | O_EXCL | O_WRONLY | O_RDWR | O_TRUNC))
		return 0;
	if (!p_filp_open || !p_get_unused_fd_flags || !p_fd_install)
		return 0;
	*handled = true;
	atomic_inc(&hit_open);
	f = rs_call_filp_open(dst, flags, mode);
	if (IS_ERR(f))
		return PTR_ERR(f);
	fd = rs_call_get_unused_fd_flags(flags & O_CLOEXEC);
	if (fd >= 0) {
		rs_call_fd_install((unsigned int)fd, f);
		return (long)fd;
	}
	rs_call_filp_close(f, NULL);
	return (long)fd;
}

static __maybe_unused noinline long rs_vfs_open2_cold(const struct pt_regs *regs, bool *handled)
{
	struct rs_open_how_min how;
	const void __user *uhow = (const void __user *)regs->regs[2];
	size_t usize = (size_t)regs->regs[3];

	*handled = false;
	if (!uhow || usize < sizeof(how) || usize > PAGE_SIZE)
		return 0;
	if (copy_from_user(&how, uhow, sizeof(how)) != 0 || how.resolve != 0)
		return 0;
	return rs_vfs_open_do((int)regs->regs[0], (const char __user *)regs->regs[1],
			      (int)how.flags, (umode_t)how.mode, handled);
}

static __maybe_unused noinline long rs_vfs_nfa_cold(const struct pt_regs *regs, bool *handled)
{
	int dfd = (int)regs->regs[0];
	const char __user *upath = (const char __user *)regs->regs[1];
	void __user *ustat = (void __user *)regs->regs[2];
	int flags = (int)regs->regs[3];
	bool is_rm = false;
	const char *dst;
	struct kstat ks;
	struct stat st;

	*handled = false;
	if (!ustat)
		return 0;
	dst = rs_vfs_match_user(dfd, upath, &is_rm);
	if (is_rm) {
		*handled = true;
		atomic_inc(&hit_lookup);
		return -ENOENT;
	}
	if (!dst)
		return 0;
	*handled = true;
	atomic_inc(&hit_lookup);
	{
		int kerr = rs_fill_su_kstat(dst, (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &ks);
		if (kerr != 0)
			return kerr;
	}
	memset(&st, 0, sizeof(st));
	st.st_dev = (unsigned long)new_encode_dev(ks.dev);
	st.st_ino = (unsigned long)ks.ino;
	st.st_mode = ks.mode;
	st.st_nlink = ks.nlink;
	st.st_uid = __kuid_val(ks.uid);
	st.st_gid = __kgid_val(ks.gid);
	st.st_rdev = (unsigned long)new_encode_dev(ks.rdev);
	st.st_size = ks.size;
	st.st_blksize = (int)ks.blksize;
	st.st_blocks = ks.blocks;
	st.st_atime = (long)ks.atime.tv_sec;
	st.st_atime_nsec = (unsigned long)ks.atime.tv_nsec;
	st.st_mtime = (long)ks.mtime.tv_sec;
	st.st_mtime_nsec = (unsigned long)ks.mtime.tv_nsec;
	st.st_ctime = (long)ks.ctime.tv_sec;
	st.st_ctime_nsec = (unsigned long)ks.ctime.tv_nsec;
	{
		bool spoofed = false;

		if (READ_ONCE(spoof_stat) && g_kstat_count > 0)
			spoofed = rs_apply_kstat_to_stat(&st);
		if (!access_ok(ustat, sizeof(st)) || copy_to_user(ustat, &st, sizeof(st)) != 0)
			return -EFAULT;
		if (spoofed)
			atomic_inc(&hit_kstat);
	}
	return 0;
}

static __maybe_unused noinline long rs_vfs_stx_cold(const struct pt_regs *regs, bool *handled)
{
int dfd = (int)regs->regs[0];
const char __user *upath = (const char __user *)regs->regs[1];
int flags = (int)regs->regs[2];
unsigned int req_mask = (unsigned int)regs->regs[3];
void __user *ustx = (void __user *)regs->regs[4];
bool is_rm = false;
const struct rs_vfs_rule *r;
const char *dst;
struct kstat ks;
struct statx stx;

*handled = false;
if (!ustx)
return 0;
r = rs_vfs_match_rule_user(dfd, upath, &is_rm);
if (is_rm) {
*handled = true;
atomic_inc(&hit_lookup);
return -ENOENT;
}
if (!r)
return 0;
dst = rs_rule_dst(r);
*handled = true;
atomic_inc(&hit_lookup);
{
int kerr = rs_fill_su_kstat(dst, (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &ks);
if (kerr != 0)
return kerr;
}
memset(&stx, 0, sizeof(stx));
stx.stx_mask = ks.result_mask;
	stx.stx_blksize = ks.blksize;
	stx.stx_nlink = ks.nlink;
	stx.stx_uid = __kuid_val(ks.uid);
	stx.stx_gid = __kgid_val(ks.gid);
	stx.stx_mode = ks.mode;
	stx.stx_ino = ks.ino;
	stx.stx_size = ks.size;
	stx.stx_blocks = ks.blocks;
	stx.stx_atime.tv_sec = ks.atime.tv_sec;
	stx.stx_atime.tv_nsec = (u32)ks.atime.tv_nsec;
	stx.stx_ctime.tv_sec = ks.ctime.tv_sec;
	stx.stx_ctime.tv_nsec = (u32)ks.ctime.tv_nsec;
	stx.stx_mtime.tv_sec = ks.mtime.tv_sec;
	stx.stx_mtime.tv_nsec = (u32)ks.mtime.tv_nsec;
	if (ks.result_mask & STATX_BTIME) {
		stx.stx_btime.tv_sec = ks.btime.tv_sec;
		stx.stx_btime.tv_nsec = (u32)ks.btime.tv_nsec;
	}
	stx.stx_rdev_major = MAJOR(ks.rdev);
	stx.stx_rdev_minor = MINOR(ks.rdev);
stx.stx_dev_major = MAJOR(ks.dev);
stx.stx_dev_minor = MINOR(ks.dev);
{
bool spoofed = false;

if (READ_ONCE(spoof_stat) && g_kstat_count > 0)
spoofed = rs_apply_kstat_to_statx(&stx);
#ifdef STATX_MNT_ID
if (req_mask & (STATX_MNT_ID | STATX_MNT_ID_UNIQUE)) {
u32 mreq = (req_mask & STATX_MNT_ID_UNIQUE) ? STATX_MNT_ID_UNIQUE : STATX_MNT_ID;
u64 live_mid = 0;

if (rs_resolve_live_visible_mnt_id(rs_rule_src(r), mreq, &live_mid)) {
stx.stx_mnt_id = live_mid;
stx.stx_mask |= mreq;
}
}
#endif
if (!access_ok(ustx, sizeof(stx)) || copy_to_user(ustx, &stx, sizeof(stx)) != 0)
			return -EFAULT;
		if (spoofed)
			atomic_inc(&hit_kstat);
	}
	return 0;
}

static __maybe_unused rs_syscall_fn rs_cfi_stat_tbl[3] = {
	rs_hook_sys_newfstatat,
	rs_hook_sys_statx,
	rs_hook_sys_fstat,
};

#ifdef RS_HAVE_KCFI
static int rs_cfi_probe_gufd(unsigned int flags) { return -EINVAL; }
static void rs_cfi_probe_pufd(unsigned int fd) {}
static void rs_cfi_probe_fdi(unsigned int fd, struct file *f) {}
static typeof(get_unused_fd_flags) *rs_cfi_gufd_tbl[1] = { rs_cfi_probe_gufd };
static typeof(put_unused_fd) *rs_cfi_pufd_tbl[1] = { rs_cfi_probe_pufd };
static typeof(fd_install) *rs_cfi_fdi_tbl[1] = { rs_cfi_probe_fdi };
#endif

static __maybe_unused noinline long rs_open_su_slow(const struct pt_regs *regs, long rv)
{
int dfd, flags;
const char __user *upath;
umode_t mode;
u32 uid;
const char *tgt;

if (likely(!rs_su_or_root_may_apply()))
return rv;
flags = (int)regs->regs[2];
if (flags & (O_CREAT | O_EXCL | O_WRONLY | O_RDWR))
return rv;
dfd = (int)regs->regs[0];
upath = (const char __user *)regs->regs[1];
mode = (umode_t)regs->regs[3];
uid = from_kuid(&init_user_ns, current_uid());
tgt = rs_resolve_su_rp_target_user(dfd, upath, uid == 0);
if (tgt && p_filp_open && p_get_unused_fd_flags && p_fd_install) {
struct file *f = rs_call_filp_open(tgt, flags & ~O_CREAT, mode);

if (!IS_ERR(f)) {
int fd = rs_call_get_unused_fd_flags(flags & O_CLOEXEC);

if (fd >= 0) {
rs_call_fd_install((unsigned int)fd, f);
atomic_inc(&hit_su);
return (long)fd;
}
rs_call_filp_close(f, NULL);
}
}
return rv;
}

static __maybe_unused noinline long rs_hook_sys_openat(const struct pt_regs *regs)
{
atomic_long_t *inf;
long rv;

inf = rs_inflight_enter();
if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0],
     (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = 0;
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;
		rv = rs_vfs_open_do((int)regs->regs[0], (const char __user *)regs->regs[1], (int)regs->regs[2], (umode_t)regs->regs[3], &h);
		if (h) { rs_inflight_exit(inf); return rv; }
	}
	rv = orig_sys_open(regs);
if (unlikely(rv == -ENOENT && regs && rs_su_or_root_may_apply()))
		rv = rs_open_su_slow(regs, rv);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_open2_su_slow(const struct pt_regs *regs, long rv)
{
	struct rs_open_how_min how;
	const void __user *uhow;
	size_t usize;
	int dfd;
	const char __user *upath;
	u32 uid;
	const char *tgt;

	uhow = (const void __user *)regs->regs[2];
	usize = (size_t)regs->regs[3];
	if (!uhow || usize < sizeof(how) || usize > PAGE_SIZE)
		return rv;
	if (copy_from_user(&how, uhow, sizeof(how)) != 0)
		return rv;
	if (how.flags & (O_CREAT | O_EXCL | O_WRONLY | O_RDWR))
		return rv;
	dfd = (int)regs->regs[0];
	upath = (const char __user *)regs->regs[1];
	uid = from_kuid(&init_user_ns, current_uid());
	tgt = rs_resolve_su_rp_target_user(dfd, upath, uid == 0);
	if (tgt && p_filp_open && p_get_unused_fd_flags && p_fd_install) {
		struct file *f = rs_call_filp_open(tgt, (int)(how.flags & ~(u64)O_CREAT), (umode_t)how.mode);

		if (!IS_ERR(f)) {
			int fd = rs_call_get_unused_fd_flags((int)(how.flags & (u64)O_CLOEXEC));

			if (fd >= 0) {
				rs_call_fd_install((unsigned int)fd, f);
				atomic_inc(&hit_su);
				return (long)fd;
			}
			rs_call_filp_close(f, NULL);
		}
	}
	return rv;
}

static __maybe_unused noinline long rs_hook_sys_openat2(const struct pt_regs *regs)
{
	atomic_long_t *inf;
	long rv;

	inf = rs_inflight_enter();
	if (unlikely(READ_ONCE(hide_zw) && regs &&
		     rs_zw_should_block_user((int)regs->regs[0],
					     (const char __user *)regs->regs[1]))) {
		rs_inflight_exit(inf);
		return -ENOENT;
	}
	rv = 0;
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;
		rv = rs_vfs_open2_cold(regs, &h);
		if (h) { rs_inflight_exit(inf); return rv; }
	}
	rv = orig_sys_open2(regs);
	if (unlikely(rv == -ENOENT && regs && rs_su_or_root_may_apply()))
		rv = rs_open2_su_slow(regs, rv);
	rs_inflight_exit(inf);
	return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_open_tbl[2] = {
	rs_hook_sys_openat,
	rs_hook_sys_openat2,
};

static void rs_try_install_sct_open_hook(void)
{
rs_syscall_fn *sct;

if ((sct_open_active && sct_open2_active) || rs_resolve_fs_syms() < 0)
return;
if (!p_filp_open || !p_filp_close || !p_get_unused_fd_flags || !p_fd_install)
return;
#ifdef RS_HAVE_KCFI
{
u32 kg = 0, kp = 0, kf = 0;

if (copy_from_kernel_nofault(&kg, (const char *)p_get_unused_fd_flags - 4, 4) != 0 ||
    copy_from_kernel_nofault(&kp, (const char *)p_put_unused_fd - 4, 4) != 0 ||
    copy_from_kernel_nofault(&kf, (const char *)p_fd_install - 4, 4) != 0)
return;
if (kg != *(const u32 *)((const char *)READ_ONCE(rs_cfi_gufd_tbl[0]) - 4) ||
    kp != *(const u32 *)((const char *)READ_ONCE(rs_cfi_pufd_tbl[0]) - 4) ||
    kf != *(const u32 *)((const char *)READ_ONCE(rs_cfi_fdi_tbl[0]) - 4))
return;
}
#endif
sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
if (!sct)
return;

if (!sct_open_active &&
	    rs_install_one_sct(sct, __NR_openat, "__arm64_sys_openat",
			       rs_hook_sys_openat, READ_ONCE(rs_cfi_open_tbl[0]),
			       &orig_sys_open, &g_sct_open_slot)) {
		sct_open_active = true;
		pr_info("rs_vfs: sct_open active!\n");
	}
	if (!sct_open2_active &&
	    rs_install_one_sct(sct, __NR_openat2, "__arm64_sys_openat2",
			       rs_hook_sys_openat2, READ_ONCE(rs_cfi_open_tbl[1]),
			       &orig_sys_open2, &g_sct_open2_slot)) {
		sct_open2_active = true;
		pr_info("rs_vfs: sct_open2 active!\n");
	}
}

struct rs_uapi_statfs {
	long f_type;
	long f_bsize;
	u64 f_blocks;
	u64 f_bfree;
	u64 f_bavail;
	u64 f_files;
	u64 f_ffree;
	__kernel_fsid_t f_fsid;
	long f_namelen;
	long f_frsize;
	long f_flags;
	long f_spare[4];
};

static inline void rs_fill_uapi_statfs(struct rs_uapi_statfs *st,
				       const struct rs_kstatfs_spoof *sf)
{
	st->f_type = sf->f_type;
	st->f_bsize = sf->f_bsize;
	st->f_blocks = sf->f_blocks;
	st->f_bfree = sf->f_bfree;
	st->f_bavail = sf->f_bavail;
	st->f_files = sf->f_files;
	st->f_ffree = sf->f_ffree;
	st->f_fsid = sf->f_fsid;
	st->f_namelen = sf->f_namelen;
	st->f_frsize = sf->f_frsize;
	st->f_flags = sf->f_flags;
}

static __maybe_unused noinline long rs_vfs_sfs_cold(const struct pt_regs *regs, bool *handled)
{
	const char __user *upath = (const char __user *)regs->regs[0];
	void __user *ubuf = (void __user *)regs->regs[1];
	const struct rs_vfs_rule *r;
	bool is_rm = false;

	*handled = false;
	if (!upath)
		return 0;
	r = rs_vfs_match_rule_user(AT_FDCWD, upath, &is_rm);
	if (is_rm) {
		*handled = true;
		atomic_inc(&hit_lookup);
		return -ENOENT;
	}
	if (r && (r->flags & (RS_RULE_NEW_FILE | RS_RULE_NEW_DIR | RS_RULE_SYMLINK)) &&
	    r->dst_ino && ubuf && g_kstat_count > 0) {
		const struct rs_kstat_entry *ks =
			rs_kstat_lookup((u64)new_encode_dev(r->dst_dev), (u64)r->dst_ino);

		if (ks && ks->kfs.valid) {
			struct rs_uapi_statfs st;

			*handled = true;
			if (!access_ok(ubuf, sizeof(st)))
				return -EFAULT;
			memset(&st, 0, sizeof(st));
			rs_fill_uapi_statfs(&st, &ks->kfs);
			if (copy_to_user(ubuf, &st, sizeof(st)) != 0)
				return -EFAULT;
			atomic_inc(&hit_lookup);
			return 0;
		}
	}
	return 0;
}

static __maybe_unused noinline long rs_hook_sys_statfs(const struct pt_regs *regs)
{
	atomic_long_t *inf;
	long rv;

	inf = rs_inflight_enter();
	if (unlikely(READ_ONCE(hide_zw) && regs &&
		     rs_zw_should_block_user(AT_FDCWD,
					     (const char __user *)regs->regs[0]))) {
		rs_inflight_exit(inf);
		return -ENOENT;
	}
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool h = false;

		rv = rs_vfs_sfs_cold(regs, &h);
		if (h) {
			rs_inflight_exit(inf);
			return rv;
		}
	}
	rv = orig_sys_sfs(regs);
	rs_inflight_exit(inf);
	return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_sfs_tbl[1] = {
	rs_hook_sys_statfs,
};

static void rs_try_install_sct_statfs_hook(void)
{
	rs_syscall_fn *sct;

	if (sct_sfs_active || rs_resolve_kln() < 0)
		return;
	sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
	if (!sct)
		return;
	if (rs_install_one_sct(sct, __NR_statfs, "__arm64_sys_statfs",
			       rs_hook_sys_statfs, READ_ONCE(rs_cfi_sfs_tbl[0]),
			       &orig_sys_sfs, &g_sct_sfs_slot)) {
		sct_sfs_active = true;
		pr_info("rs_vfs: sct_sfs active!\n");
	}
}

static const struct rs_kstatfs_spoof *rs_lookup_fd_kfs(unsigned int target_fd)
{
	struct files_struct *files;
	struct fdtable *fdt;
	struct file *f = NULL;
	const struct rs_kstatfs_spoof *kfs = NULL;

	if (!in_task() || !current->files)
		return NULL;
	files = current->files;
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	if (target_fd < fdt->max_fds)
		f = rcu_dereference_protected(fdt->fd[target_fd],
					      lockdep_is_held(&files->file_lock));
	if (f) {
		struct inode *in = file_inode(f);

		if (in && in->i_sb && g_kstat_count > 0) {
			const struct rs_kstat_entry *ks =
				rs_kstat_lookup((u64)new_encode_dev(in->i_sb->s_dev),
						(u64)in->i_ino);

			if (ks && ks->kfs.valid)
				kfs = &ks->kfs;
		}
		if (!kfs && in && in->i_sb &&
		    in->i_sb->s_magic == OVERLAYFS_SUPER_MAGIC &&
		    g_mount_hide_count > 0 && p_d_path) {
			char pbuf[RS_VFS_MAX_PATH];
			struct path fp = f->f_path;
			char *dp = rs_call_d_path(&fp, pbuf, sizeof(pbuf));

			if (!IS_ERR_OR_NULL(dp) && dp[0] == '/') {
				const struct rs_mount_hide *mh = rs_match_mount_hide(dp, strlen(dp));

				if (mh && mh->kfs.valid)
					kfs = &mh->kfs;
			}
		}
	}
	spin_unlock(&files->file_lock);
	return kfs;
}

static __maybe_unused noinline void rs_fstatfs_spoof_cold(const struct pt_regs *regs)
{
const struct rs_kstatfs_spoof *sf;
void __user *ubuf;
struct rs_uapi_statfs st;
const size_t wlen = offsetof(struct rs_uapi_statfs, f_spare);

if (unlikely(!in_task() || !current->mm))
return;
ubuf = (void __user *)regs->regs[1];
if (!ubuf || !access_ok(ubuf, sizeof(st)))
return;
sf = rs_lookup_fd_kfs((unsigned int)regs->regs[0]);
if (!sf || !sf->valid)
return;
rs_fill_uapi_statfs(&st, sf);
if (copy_to_user(ubuf, &st, wlen) == 0)
atomic_inc(&hit_kstat);
}

static __maybe_unused noinline long rs_hook_sys_fstatfs(const struct pt_regs *regs)
{
	atomic_long_t *inf;
	long rv;

	inf = rs_inflight_enter();
	rv = orig_sys_fsfs(regs);
	if (unlikely(rv == 0 && regs && READ_ONCE(spoof_stat) &&
		     (g_kstat_count > 0 || g_mount_hide_count > 0)))
		rs_fstatfs_spoof_cold(regs);
	rs_inflight_exit(inf);
	return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_fsfs_tbl[1] = {
	rs_hook_sys_fstatfs,
};

static void rs_try_install_sct_fstatfs_hook(void)
{
	rs_syscall_fn *sct;

	if (sct_fsfs_active || rs_resolve_kln() < 0)
		return;
	sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
	if (!sct)
		return;
	if (rs_install_one_sct(sct, __NR_fstatfs, "__arm64_sys_fstatfs",
			       rs_hook_sys_fstatfs, READ_ONCE(rs_cfi_fsfs_tbl[0]),
			       &orig_sys_fsfs, &g_sct_fsfs_slot)) {
		sct_fsfs_active = true;
		pr_info("rs_vfs: sct_fsfs active!\n");
	}
}

static inline const struct rs_dir_mod *rs_dir_mod_lookup(u64 enc_dev, u64 ino)
{
	const struct rs_dir_mod *dm;
	u64 v;
	u32 b;

	if (likely(!g_dir_buckets || g_dir_count <= 0))
		return NULL;
	v = ino ^ (enc_dev * 0x9e3779b97f4a7c15ULL);
	v ^= v >> 32;
	v *= 0xff51afd7ed558ccdULL;
	b = (u32)((v ^ (v >> 32)) & g_dir_mask);
	for (dm = g_dir_buckets[b]; dm; dm = dm->next) {
		if (dm->dir_ino == ino && dm->dir_dev == enc_dev)
			return dm;
	}
	return NULL;
}

static const struct rs_dir_mod *rs_get_fd_dir_mod(unsigned int target_fd,
						   const struct file **filp_out)
{
	struct files_struct *files;
	struct fdtable *fdt;
	struct file *f = NULL;
	const struct rs_dir_mod *dm = NULL;

	*filp_out = NULL;
	if (!in_task() || !current->files || !g_dir_buckets || g_dir_count <= 0)
		return NULL;
	files = current->files;
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	if (target_fd < fdt->max_fds)
		f = rcu_dereference_protected(fdt->fd[target_fd],
					      lockdep_is_held(&files->file_lock));
	if (f) {
		struct inode *in = file_inode(f);

		if (in && in->i_sb && S_ISDIR(in->i_mode)) {
			dm = rs_dir_mod_lookup((u64)new_encode_dev(in->i_sb->s_dev),
					       (u64)in->i_ino);
			if (dm)
				*filp_out = f;
		}
	}
	spin_unlock(&files->file_lock);
	return dm;
}

static inline u32 rs_gd_hash(const struct file *filp)
{
unsigned long v = (unsigned long)filp;

return (u32)((v >> 6) ^ (v >> 14)) & RS_GD_HASH_MASK;
}

static u32 rs_gd_state_get(const struct file *filp)
{
unsigned long flags;
u32 idx = 0, b = rs_gd_hash(filp);
const struct dentry *de = filp ? filp->f_path.dentry : NULL;
struct rs_gd_node *nd;

spin_lock_irqsave(&g_gd_state_lock, flags);
for (nd = g_gd_buckets[b]; nd; nd = nd->next) {
if (nd->filp == filp && nd->dentry == de) {
idx = nd->next_idx;
nd->seq = ++g_gd_seq;
break;
}
}
spin_unlock_irqrestore(&g_gd_state_lock, flags);
return idx;
}

static void rs_gd_state_set(const struct file *filp, u32 next_idx)
{
unsigned long flags;
u32 b = rs_gd_hash(filp);
const struct dentry *de = filp ? filp->f_path.dentry : NULL;
struct rs_gd_node *nd, *prev = NULL, *new_nd = NULL;

if (!filp)
return;
if (next_idx != 0)
new_nd = kmalloc(sizeof(*new_nd), GFP_KERNEL);

spin_lock_irqsave(&g_gd_state_lock, flags);
for (nd = g_gd_buckets[b]; nd; prev = nd, nd = nd->next) {
if (nd->filp == filp) {
if (next_idx == 0) {
if (prev) prev->next = nd->next;
else g_gd_buckets[b] = nd->next;
g_gd_live_count--;
spin_unlock_irqrestore(&g_gd_state_lock, flags);
kfree(nd);
kfree(new_nd);
return;
}
nd->dentry = de;
nd->next_idx = next_idx;
nd->seq = ++g_gd_seq;
spin_unlock_irqrestore(&g_gd_state_lock, flags);
kfree(new_nd);
return;
}
}
if (next_idx != 0 && new_nd) {
struct rs_gd_node *evict = NULL;

if (g_gd_live_count >= RS_GD_MAX_LIVE) {
u32 bi, min_b = 0;
u64 min_seq = ~0ULL;
struct rs_gd_node *min_prev = NULL;

for (bi = 0; bi < RS_GD_HASH_SZ; bi++) {
struct rs_gd_node *c, *cp = NULL;

for (c = g_gd_buckets[bi]; c; cp = c, c = c->next) {
if (c->seq < min_seq) {
min_seq = c->seq;
evict = c;
min_prev = cp;
min_b = bi;
}
}
}
if (evict) {
if (min_prev) min_prev->next = evict->next;
else g_gd_buckets[min_b] = evict->next;
g_gd_live_count--;
}
}
new_nd->filp = filp;
new_nd->dentry = de;
new_nd->next_idx = next_idx;
new_nd->seq = ++g_gd_seq;
new_nd->next = g_gd_buckets[b];
g_gd_buckets[b] = new_nd;
g_gd_live_count++;
spin_unlock_irqrestore(&g_gd_state_lock, flags);
kfree(evict);
return;
}
spin_unlock_irqrestore(&g_gd_state_lock, flags);
kfree(new_nd);
}

static void rs_gd_state_clear_all(void)
{
unsigned long flags;
u32 bi;
struct rs_gd_node *head = NULL;

spin_lock_irqsave(&g_gd_state_lock, flags);
for (bi = 0; bi < RS_GD_HASH_SZ; bi++) {
while (g_gd_buckets[bi]) {
struct rs_gd_node *nd = g_gd_buckets[bi];

g_gd_buckets[bi] = nd->next;
nd->next = head;
head = nd;
}
}
g_gd_live_count = 0;
spin_unlock_irqrestore(&g_gd_state_lock, flags);
while (head) {
struct rs_gd_node *nx = head->next;

kfree(head);
head = nx;
}
}

static bool rs_gd_child_is_hidden(const struct rs_dir_mod *dm, const char *name, size_t nlen)
{
	char full[RS_VFS_MAX_PATH];
	size_t flen;
	bool is_rm = false;

	if (dm->wipe_stock)
		return true;
	if (!dm->dir_len || dm->dir_len + 1 + nlen >= sizeof(full))
		return false;
	memcpy(full, g_dir_arena + dm->dir_off, dm->dir_len);
	if (dm->dir_len == 1 && full[0] == '/') {
		memcpy(full + 1, name, nlen + 1);
		flen = 1 + nlen;
	} else {
		full[dm->dir_len] = '/';
		memcpy(full + dm->dir_len + 1, name, nlen + 1);
		flen = dm->dir_len + 1 + nlen;
	}
	(void)rs_vfs_lookup_rule_norm(full, flen, &is_rm);
	return is_rm;
}

static __maybe_unused noinline long rs_gd64_handle(const struct pt_regs *regs,
						   const struct rs_dir_mod *dm,
						   const struct file *filp)
{
	void __user *ubuf = (void __user *)regs->regs[1];
	unsigned int count = (unsigned int)regs->regs[2];
	char *kbuf;
	size_t kbuf_cap;
	long rv = 0;
	int retry;

	if (!ubuf || count < 24)
		return orig_sys_gd64(regs);

	kbuf_cap = min_t(size_t, count, 65536U);
	kbuf = kvmalloc(kbuf_cap, GFP_KERNEL);
	if (!kbuf)
		return orig_sys_gd64(regs);

	for (retry = 0; retry < 64; retry++) {
		long off = 0, out_len = 0;

		rv = orig_sys_gd64(regs);
		if (rv < 0)
			goto out;
		if (rv == 0) {
			if (dm->add_count > 0) {
				u32 idx = rs_gd_state_get(filp);
				u32 cur = 0;
				const struct rs_dir_add *a;

				if (idx < dm->add_count) {
					for (a = dm->adds; a; a = a->next, cur++) {
						unsigned short reclen;
						struct rs_dirent64 *de;

						if (cur < idx)
							continue;
						reclen = (unsigned short)ALIGN(19 + a->name_len + 1, 8);
						if ((size_t)out_len + reclen > kbuf_cap) {
							if (out_len == 0) {
								rv = -EINVAL;
								goto out;
							}
							break;
						}
						de = (struct rs_dirent64 *)(kbuf + out_len);
						memset(de, 0, reclen);
						de->d_ino = a->d_ino;
						de->d_off = (s64)(0x7000000000000000LL + (s64)cur + 1);
						de->d_reclen = reclen;
						de->d_type = a->d_type;
						memcpy(de->d_name, g_dir_arena + a->name_off, a->name_len + 1);
						out_len += reclen;
						idx = cur + 1;
					}
					rs_gd_state_set(filp, idx);
					if (out_len > 0) {
						if (copy_to_user(ubuf, kbuf, (size_t)out_len) != 0)
							rv = -EFAULT;
						else
							rv = out_len;
						goto out;
					}
				}
			}
			rv = 0;
			goto out;
		}

		if (dm->add_count > 0)
			rs_gd_state_set(filp, 0);
		if ((size_t)rv > kbuf_cap)
			goto out;
		if (copy_from_user(kbuf, ubuf, (size_t)rv) != 0) {
			rv = -EFAULT;
			goto out;
		}

		while (off < rv) {
			struct rs_dirent64 *de = (struct rs_dirent64 *)(kbuf + off);
			unsigned short rlen = de->d_reclen;
			size_t nlen;
			bool is_dot, is_dotdot;

			if (rlen < 20 || off + rlen > rv)
				break;
			nlen = strnlen(de->d_name, rlen - 19);
			is_dot = (nlen == 1 && de->d_name[0] == '.');
			is_dotdot = (nlen == 2 && de->d_name[0] == '.' && de->d_name[1] == '.');

			if (is_dot || is_dotdot) {
				if (dm->is_staged_new_dir) {
					if (is_dot && dm->self_spoof_ino)
						de->d_ino = dm->self_spoof_ino;
					else if (is_dotdot && dm->parent_spoof_ino)
						de->d_ino = dm->parent_spoof_ino;
				}
			} else {
				if (rs_gd_child_is_hidden(dm, de->d_name, nlen)) {
					off += rlen;
					continue;
				}
				if (dm->is_staged_new_dir && READ_ONCE(spoof_stat) &&
				    g_kstat_count > 0) {
					const struct rs_kstat_entry *ks =
						rs_kstat_lookup(dm->dir_dev, de->d_ino);
					if (ks && ks->spoof_ino)
						de->d_ino = ks->spoof_ino;
				}
			}

			if (out_len != off)
				memmove(kbuf + out_len, kbuf + off, rlen);
			out_len += rlen;
			off += rlen;
		}

		if (out_len > 0) {
			if (copy_to_user(ubuf, kbuf, (size_t)out_len) != 0)
				rv = -EFAULT;
			else
				rv = out_len;
			goto out;
		}
	}
	rv = 0;
out:
	kvfree(kbuf);
	return rv;
}

static __maybe_unused noinline long rs_hook_sys_getdents64(const struct pt_regs *regs)
{
	atomic_long_t *inf = rs_inflight_enter();
	const struct file *filp = NULL;
	const struct rs_dir_mod *dm = NULL;
	long rv;

	if (unlikely(regs && g_dir_count > 0))
		dm = rs_get_fd_dir_mod((unsigned int)regs->regs[0], &filp);
	if (unlikely(dm))
		rv = rs_gd64_handle(regs, dm, filp);
	else
		rv = orig_sys_gd64(regs);
	rs_inflight_exit(inf);
	return rv;
}

static __maybe_unused noinline long rs_hook_sys_readlinkat(const struct pt_regs *regs)
{
	atomic_long_t *inf = rs_inflight_enter();
	long rv;

	if (unlikely(READ_ONCE(hide_zw) && regs &&
		     rs_zw_should_block_user((int)regs->regs[0],
					     (const char __user *)regs->regs[1]))) {
		rs_inflight_exit(inf);
		return -ENOENT;
	}
	if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
		bool is_rm = false;
		const struct rs_vfs_rule *r =
			rs_vfs_match_rule_user((int)regs->regs[0],
					       (const char __user *)regs->regs[1],
					       &is_rm);

		if (is_rm) {
			rs_inflight_exit(inf);
			return -ENOENT;
		}
		if (r && (r->flags & RS_RULE_SYMLINK) && r->link_len > 0) {
			char __user *ubuf = (char __user *)regs->regs[2];
			int bufsiz = (int)regs->regs[3];

			if (!ubuf || bufsiz <= 0) {
				rs_inflight_exit(inf);
				return -EINVAL;
			}
			{
				size_t wlen = min_t(size_t, r->link_len, (size_t)bufsiz);

				if (!access_ok(ubuf, wlen) ||
				    copy_to_user(ubuf, rs_rule_link(r), wlen) != 0) {
					rs_inflight_exit(inf);
					return -EFAULT;
				}
				atomic_inc(&hit_lookup);
				rs_inflight_exit(inf);
				return (long)wlen;
			}
		}
	}
	rv = orig_sys_rl(regs);
	if (unlikely(rv > 0 && regs && READ_ONCE(spoof_stat) &&
		     g_kstat_count > 0 && in_task() && current->mm)) {
		const struct rs_kstat_entry *ks =
			rs_rl_match_proc_target((int)regs->regs[0],
						(const char __user *)regs->regs[1]);
		if (ks && ks->orig_src_len > 0) {
			char __user *ubuf = (char __user *)regs->regs[2];
			int bufsiz = (int)regs->regs[3];

			if (ubuf && bufsiz > 0) {
				size_t wlen = min_t(size_t, ks->orig_src_len, (size_t)bufsiz);

				if (access_ok(ubuf, wlen) &&
				    copy_to_user(ubuf, ks->orig_src, wlen) == 0) {
					rv = (long)wlen;
					atomic_inc(&hit_kstat);
				}
			}
		}
	}
	rs_inflight_exit(inf);
	return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_gd_rl_tbl[2] = {
	rs_hook_sys_getdents64,
	rs_hook_sys_readlinkat,
};

static void rs_try_install_sct_gd64_hook(void)
{
	rs_syscall_fn *sct;

	if (sct_gd64_active || rs_resolve_kln() < 0)
		return;
	sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
	if (!sct)
		return;
	if (rs_install_one_sct(sct, __NR_getdents64, "__arm64_sys_getdents64",
			       rs_hook_sys_getdents64, READ_ONCE(rs_cfi_gd_rl_tbl[0]),
			       &orig_sys_gd64, &g_sct_gd64_slot)) {
		sct_gd64_active = true;
		pr_info("rs_vfs: sct_gd64 active!\n");
	}
}

static void rs_try_install_sct_readlink_hook(void)
{
	rs_syscall_fn *sct;

	if (sct_rl_active || rs_resolve_kln() < 0)
		return;
	sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
	if (!sct)
		return;
	if (rs_install_one_sct(sct, __NR_readlinkat, "__arm64_sys_readlinkat",
			       rs_hook_sys_readlinkat, READ_ONCE(rs_cfi_gd_rl_tbl[1]),
			       &orig_sys_rl, &g_sct_rl_slot)) {
		sct_rl_active = true;
		pr_info("rs_vfs: sct_rl active!\n");
	}
}


static __maybe_unused noinline long rs_vfs_xattr_cold(const struct pt_regs *regs,
       bool is_list, bool nofollow,
       bool *handled)
{
const char __user *upath = (const char __user *)regs->regs[0];
bool is_rm = false;
const struct rs_vfs_rule *r;
char target[RS_VFS_MAX_PATH];
struct path kp;
int hop = 0;
long rv;

*handled = false;
r = rs_vfs_match_rule_user(AT_FDCWD, upath, &is_rm);
if (is_rm) {
*handled = true;
atomic_inc(&hit_lookup);
return -ENOENT;
}
if (!r)
return 0;

strscpy(target, rs_rule_dst(r), sizeof(target));
if (!nofollow) {
while ((r->flags & RS_RULE_SYMLINK) && r->link_len > 0 &&
       rs_rule_link(r)[0] == '/' && hop++ < 4) {
bool next_rm = false;
const struct rs_vfs_rule *nr;
char norm_l[RS_VFS_MAX_PATH];
size_t nl = rs_normalize_abs_path(rs_rule_link(r), norm_l, sizeof(norm_l));

if (nl == 0)
break;
nr = rs_vfs_lookup_rule_norm(norm_l, nl, &next_rm);
if (next_rm) {
*handled = true;
atomic_inc(&hit_lookup);
return -ENOENT;
}
if (!nr)
break;
r = nr;
strscpy(target, rs_rule_dst(r), sizeof(target));
}
}

if (!p_kern_path || !p_path_put)
return 0;
if (is_list && !p_vfs_listxattr)
return 0;
if (!is_list && !p_vfs_getxattr)
return 0;

*handled = true;
atomic_inc(&hit_lookup);
rv = rs_call_kern_path(target, nofollow ? 0 : LOOKUP_FOLLOW, &kp);
if (rv != 0)
return rv;

if (is_list) {
char __user *ulist = (char __user *)regs->regs[1];
size_t usize = (size_t)regs->regs[2];
size_t ksz = min_t(size_t, usize, 65536U);
char *kbuf = NULL;

if (ksz > 0) {
kbuf = kvmalloc(ksz, GFP_KERNEL);
if (!kbuf) {
rs_call_path_put(&kp);
return -ENOMEM;
}
}
rv = rs_call_vfs_listxattr(kp.dentry, kbuf, ksz);
if (rv > 0 && kbuf && ulist) {
if (!access_ok(ulist, (size_t)rv) ||
    copy_to_user(ulist, kbuf, (size_t)rv) != 0)
rv = -EFAULT;
}
kvfree(kbuf);
rs_call_path_put(&kp);
return rv;
} else {
const char __user *uname = (const char __user *)regs->regs[1];
void __user *uval = (void __user *)regs->regs[2];
size_t usize = (size_t)regs->regs[3];
char kname[256];
long nlen;
size_t ksz;
void *kbuf = NULL;

if (!uname) {
rs_call_path_put(&kp);
return -EFAULT;
}
nlen = strncpy_from_user(kname, uname, sizeof(kname) - 1);
if (nlen <= 0) {
rs_call_path_put(&kp);
return nlen < 0 ? nlen : -ERANGE;
}
kname[nlen] = '\0';
ksz = min_t(size_t, usize, 65536U);
if (ksz > 0) {
kbuf = kvmalloc(ksz, GFP_KERNEL);
if (!kbuf) {
rs_call_path_put(&kp);
return -ENOMEM;
}
}
rv = rs_call_vfs_getxattr(&kp, kname, kbuf, ksz);
if (rv > 0 && kbuf && uval) {
if (!access_ok(uval, (size_t)rv) ||
    copy_to_user(uval, kbuf, (size_t)rv) != 0)
rv = -EFAULT;
}
kvfree(kbuf);
rs_call_path_put(&kp);
return rv;
}
}

static __maybe_unused noinline long rs_hook_sys_getxattr(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user(AT_FDCWD, (const char __user *)regs->regs[0]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
bool h = false;
rv = rs_vfs_xattr_cold(regs, false, false, &h);
if (h) { rs_inflight_exit(inf); return rv; }
}
rv = orig_sys_gx(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_lgetxattr(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user(AT_FDCWD, (const char __user *)regs->regs[0]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
bool h = false;
rv = rs_vfs_xattr_cold(regs, false, true, &h);
if (h) { rs_inflight_exit(inf); return rv; }
}
rv = orig_sys_lgx(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_listxattr(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user(AT_FDCWD, (const char __user *)regs->regs[0]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
bool h = false;
rv = rs_vfs_xattr_cold(regs, true, false, &h);
if (h) { rs_inflight_exit(inf); return rv; }
}
rv = orig_sys_lx(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_llistxattr(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user(AT_FDCWD, (const char __user *)regs->regs[0]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
if (unlikely(READ_ONCE(g_vfs_sct_active) && regs)) {
bool h = false;
rv = rs_vfs_xattr_cold(regs, true, true, &h);
if (h) { rs_inflight_exit(inf); return rv; }
}
rv = orig_sys_llx(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_xattr_tbl[4] = {
rs_hook_sys_getxattr,
rs_hook_sys_lgetxattr,
rs_hook_sys_listxattr,
rs_hook_sys_llistxattr,
};

#ifdef RS_HAVE_KCFI
#ifdef RS_VFS_GETXATTR_IDMAP
static ssize_t rs_cfi_probe_vgx(struct mnt_idmap *idmap, struct dentry *d, const char *n, void *v, size_t s) { return -EINVAL; }
#elif defined(RS_VFS_GETXATTR_USERNS)
static ssize_t rs_cfi_probe_vgx(struct user_namespace *ns, struct dentry *d, const char *n, void *v, size_t s) { return -EINVAL; }
#else
static ssize_t rs_cfi_probe_vgx(struct dentry *d, const char *n, void *v, size_t s) { return -EINVAL; }
#endif
static ssize_t rs_cfi_probe_vlx(struct dentry *d, char *l, size_t s) { return -EINVAL; }
static typeof(vfs_getxattr) *rs_cfi_vgx_tbl[1] = { rs_cfi_probe_vgx };
static typeof(vfs_listxattr) *rs_cfi_vlx_tbl[1] = { rs_cfi_probe_vlx };
#endif

static void rs_try_install_sct_xattr_hooks(void)
{
rs_syscall_fn *sct;

if (rs_resolve_fs_syms() < 0)
return;
#ifdef RS_HAVE_KCFI
if (p_vfs_getxattr) {
u32 kc = 0, mc = *(const u32 *)((const char *)READ_ONCE(rs_cfi_vgx_tbl[0]) - 4);
if (copy_from_kernel_nofault(&kc, (const char *)p_vfs_getxattr - 4, 4) != 0 || kc != mc) {
pr_info("rs_vfs: vfs_getxattr cfi mismatch (%x != %x)\n", kc, mc);
p_vfs_getxattr = NULL;
}
}
if (p_vfs_listxattr) {
u32 kc = 0, mc = *(const u32 *)((const char *)READ_ONCE(rs_cfi_vlx_tbl[0]) - 4);
if (copy_from_kernel_nofault(&kc, (const char *)p_vfs_listxattr - 4, 4) != 0 || kc != mc) {
pr_info("rs_vfs: vfs_listxattr cfi mismatch (%x != %x)\n", kc, mc);
p_vfs_listxattr = NULL;
}
}
#endif
sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
if (!sct)
return;
if (!sct_gx_active &&
    rs_install_one_sct(sct, __NR_getxattr, "__arm64_sys_getxattr",
       rs_hook_sys_getxattr, READ_ONCE(rs_cfi_xattr_tbl[0]),
       &orig_sys_gx, &g_sct_gx_slot))
sct_gx_active = true;
if (!sct_lgx_active &&
    rs_install_one_sct(sct, __NR_lgetxattr, "__arm64_sys_lgetxattr",
       rs_hook_sys_lgetxattr, READ_ONCE(rs_cfi_xattr_tbl[1]),
       &orig_sys_lgx, &g_sct_lgx_slot))
sct_lgx_active = true;
if (!sct_lx_active &&
    rs_install_one_sct(sct, __NR_listxattr, "__arm64_sys_listxattr",
       rs_hook_sys_listxattr, READ_ONCE(rs_cfi_xattr_tbl[2]),
       &orig_sys_lx, &g_sct_lx_slot))
sct_lx_active = true;
if (!sct_llx_active &&
    rs_install_one_sct(sct, __NR_llistxattr, "__arm64_sys_llistxattr",
       rs_hook_sys_llistxattr, READ_ONCE(rs_cfi_xattr_tbl[3]),
       &orig_sys_llx, &g_sct_llx_slot))
sct_llx_active = true;
}

static __maybe_unused noinline long rs_hook_sys_mkdirat(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_mk(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_unlinkat(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_ul(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_renameat(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     (rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]) ||
      rs_zw_should_block_user((int)regs->regs[2], (const char __user *)regs->regs[3])))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_rn(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_renameat2(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     (rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]) ||
      rs_zw_should_block_user((int)regs->regs[2], (const char __user *)regs->regs[3])))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_rn2(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_fchmodat(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_fcm(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_fchmodat2(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs &&
     rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_fcm2(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_utimensat(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
long rv;

if (unlikely(READ_ONCE(hide_zw) && regs && regs->regs[1] &&
     rs_zw_should_block_user((int)regs->regs[0], (const char __user *)regs->regs[1]))) {
rs_inflight_exit(inf);
return -ENOENT;
}
rv = orig_sys_utm(regs);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_zw_path_tbl[7] = {
rs_hook_sys_mkdirat,
rs_hook_sys_unlinkat,
rs_hook_sys_renameat,
rs_hook_sys_renameat2,
rs_hook_sys_fchmodat,
rs_hook_sys_fchmodat2,
rs_hook_sys_utimensat,
};

static void rs_try_install_sct_zw_path_hooks(void)
{
rs_syscall_fn *sct;

if (rs_resolve_kln() < 0)
return;
sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
if (!sct)
return;
if (!sct_mk_active &&
    rs_install_one_sct(sct, __NR_mkdirat, "__arm64_sys_mkdirat",
       rs_hook_sys_mkdirat, READ_ONCE(rs_cfi_zw_path_tbl[0]),
       &orig_sys_mk, &g_sct_mk_slot))
sct_mk_active = true;
if (!sct_ul_active &&
    rs_install_one_sct(sct, __NR_unlinkat, "__arm64_sys_unlinkat",
       rs_hook_sys_unlinkat, READ_ONCE(rs_cfi_zw_path_tbl[1]),
       &orig_sys_ul, &g_sct_ul_slot))
sct_ul_active = true;
if (!sct_rn_active &&
    rs_install_one_sct(sct, __NR_renameat, "__arm64_sys_renameat",
       rs_hook_sys_renameat, READ_ONCE(rs_cfi_zw_path_tbl[2]),
       &orig_sys_rn, &g_sct_rn_slot))
sct_rn_active = true;
if (!sct_rn2_active &&
    rs_install_one_sct(sct, __NR_renameat2, "__arm64_sys_renameat2",
       rs_hook_sys_renameat2, READ_ONCE(rs_cfi_zw_path_tbl[3]),
       &orig_sys_rn2, &g_sct_rn2_slot))
sct_rn2_active = true;
if (!sct_fcm_active &&
    rs_install_one_sct(sct, __NR_fchmodat, "__arm64_sys_fchmodat",
       rs_hook_sys_fchmodat, READ_ONCE(rs_cfi_zw_path_tbl[4]),
       &orig_sys_fcm, &g_sct_fcm_slot))
sct_fcm_active = true;
if (!sct_fcm2_active &&
    rs_install_one_sct(sct, __NR_fchmodat2, "__arm64_sys_fchmodat2",
       rs_hook_sys_fchmodat2, READ_ONCE(rs_cfi_zw_path_tbl[5]),
       &orig_sys_fcm2, &g_sct_fcm2_slot))
sct_fcm2_active = true;
if (!sct_utm_active &&
    rs_install_one_sct(sct, __NR_utimensat, "__arm64_sys_utimensat",
       rs_hook_sys_utimensat, READ_ONCE(rs_cfi_zw_path_tbl[6]),
       &orig_sys_utm, &g_sct_utm_slot))
sct_utm_active = true;
}

static bool rs_resolve_fdinfo_spoof(struct file *fdinfo_file,
    bool *has_ino_out, u64 *spoof_ino_out,
    u32 *spoof_mnt_out)
{
struct dentry *de, *pdir, *pid_dir;
u32 pid_val = 0, target_fd = 0;
struct files_struct *files;
struct fdtable *fdt;
struct file *tf = NULL;
bool found = false;
char src_path[RS_VFS_MAX_PATH];

*has_ino_out = false;
*spoof_ino_out = 0;
*spoof_mnt_out = 0;
src_path[0] = '\0';

if (!fdinfo_file || !in_task() || !current->mm || !current->files)
return false;
de = fdinfo_file->f_path.dentry;
if (!de || !de->d_parent || !de->d_parent->d_parent)
return false;
pdir = de->d_parent;
pid_dir = pdir->d_parent;
if (strcmp(pdir->d_name.name, "fdinfo") != 0)
return false;
if (strcmp(pid_dir->d_name.name, "self") != 0) {
if (kstrtou32(pid_dir->d_name.name, 10, &pid_val) != 0 ||
    (pid_val != (u32)current->tgid && pid_val != (u32)current->pid))
return false;
}
if (kstrtou32(de->d_name.name, 10, &target_fd) != 0)
return false;

files = current->files;
spin_lock(&files->file_lock);
fdt = files_fdtable(files);
if (target_fd < fdt->max_fds)
tf = rcu_dereference_protected(fdt->fd[target_fd],
       lockdep_is_held(&files->file_lock));
if (tf) {
struct inode *in = file_inode(tf);

if (in && in->i_sb && READ_ONCE(spoof_stat) && g_kstat_count > 0) {
const struct rs_kstat_entry *ks =
rs_kstat_lookup((u64)new_encode_dev(in->i_sb->s_dev),
(u64)in->i_ino);
if (ks) {
*has_ino_out = true;
*spoof_ino_out = ks->spoof_ino;
if (ks->orig_src_len > 0)
strscpy(src_path, ks->orig_src, sizeof(src_path));
found = true;
}
}
if (!found && in && in->i_sb &&
    in->i_sb->s_magic == OVERLAYFS_SUPER_MAGIC &&
    READ_ONCE(hide_mounts) && g_mount_hide_count > 0 && p_d_path) {
char pbuf[RS_VFS_MAX_PATH];
struct path fp = tf->f_path;
char *dp = rs_call_d_path(&fp, pbuf, sizeof(pbuf));

if (!IS_ERR_OR_NULL(dp) && dp[0] == '/' &&
    rs_match_mount_hide(dp, strlen(dp))) {
strscpy(src_path, dp, sizeof(src_path));
found = true;
}
}
}
spin_unlock(&files->file_lock);

if (found && src_path[0] == '/') {
u64 live_mid = 0;

if (rs_resolve_live_visible_mnt_id(src_path, STATX_MNT_ID, &live_mid) &&
    live_mid > 0)
*spoof_mnt_out = (u32)live_mid;
}

return found && (*has_ino_out || *spoof_mnt_out > 0);
}

static void rs_rewrite_fdinfo_seq_buf(struct seq_file *m, bool has_ino,
      u64 spoof_ino, u32 spoof_mnt_id)
{
char stack_buf[512];
char *dst;
size_t dst_cap, spos = 0, opos = 0, cnt;

if (!m || !m->buf || m->count == 0 || m->count > m->size)
return;
cnt = m->count;
if (cnt + 64 <= sizeof(stack_buf)) {
dst = stack_buf;
dst_cap = sizeof(stack_buf);
} else {
dst_cap = m->size;
dst = kvmalloc(dst_cap, GFP_KERNEL);
if (!dst)
return;
}

while (spos < cnt) {
char *nl = memchr(m->buf + spos, '\n', cnt - spos);
size_t llen = nl ? (size_t)(nl - (m->buf + spos) + 1) : (cnt - spos);
const char *line = m->buf + spos;

if (has_ino && llen >= 5 && memcmp(line, "ino:\t", 5) == 0) {
opos += (size_t)scnprintf(dst + opos, dst_cap - opos,
  "ino:\t%llu\n",
  (unsigned long long)spoof_ino);
} else if (spoof_mnt_id > 0 && llen >= 8 && memcmp(line, "mnt_id:\t", 8) == 0) {
opos += (size_t)scnprintf(dst + opos, dst_cap - opos,
  "mnt_id:\t%u\n", spoof_mnt_id);
} else {
size_t cp = min_t(size_t, llen, dst_cap - opos);

if (cp > 0) {
memcpy(dst + opos, line, cp);
opos += cp;
}
}
spos += llen;
if (opos + 1 >= dst_cap)
break;
}

if (opos > 0 && opos <= m->size) {
memcpy(m->buf, dst, opos);
m->count = opos;
atomic_inc(&hit_kstat);
}
if (dst != stack_buf)
kvfree(dst);
}

static noinline int rs_cfi_seq_show_probe(struct seq_file *m, void *v) { return 0; }
static int (*rs_cfi_seq_show_tbl[1])(struct seq_file *, void *) = { rs_cfi_seq_show_probe };

static ssize_t rs_serve_fdinfo_read_common(struct file *file, char __user *ubuf,
   struct iov_iter *iter, size_t want,
   loff_t *ppos, bool has_ino,
   u64 spoof_ino, u32 spoof_mnt_id,
   bool *handled_out)
{
struct seq_file *m = (struct seq_file *)file->private_data;
loff_t pos = *ppos;
size_t n;

*handled_out = false;
if (!m)
return 0;
if (want == 0) {
*handled_out = true;
return 0;
}

mutex_lock(&m->lock);
if (m->count > 0 && pos == m->read_pos) {
/* 直接延续上次分块读 */
} else if (m->count == 0 && pos == m->read_pos && m->index == 1 && m->buf) {
mutex_unlock(&m->lock);
*handled_out = true;
return 0;
} else {
int sret;

if (!m->op || !m->op->show) {
mutex_unlock(&m->lock);
return 0;
}
#ifdef RS_HAVE_KCFI
{
u32 k_cfi = 0, m_cfi = 0;

if (copy_from_kernel_nofault(&k_cfi, (const char *)m->op->show - 4, 4) != 0) {
mutex_unlock(&m->lock);
return 0;
}
m_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_seq_show_tbl[0]) - 4);
if (k_cfi != m_cfi) {
mutex_unlock(&m->lock);
return 0;
}
}
#endif
if (!m->buf) {
m->buf = kvmalloc(PAGE_SIZE, GFP_KERNEL);
if (!m->buf) {
mutex_unlock(&m->lock);
return 0;
}
m->size = PAGE_SIZE;
}
m->from = 0;
m->count = 0;
m->index = 0;
sret = m->op->show(m, m->private);
if (sret != 0 || m->count >= m->size) {
m->from = 0;
m->count = 0;
m->index = 0;
mutex_unlock(&m->lock);
return 0;
}
rs_rewrite_fdinfo_seq_buf(m, has_ino, spoof_ino, spoof_mnt_id);
m->index = 1;
m->read_pos = pos;
if (pos >= 0 && (size_t)pos < m->count) {
m->from = (size_t)pos;
m->count -= (size_t)pos;
} else {
m->from = m->count;
m->count = 0;
}
}

*handled_out = true;
n = min_t(size_t, m->count, want);
if (n == 0) {
mutex_unlock(&m->lock);
return 0;
}
if (ubuf) {
if (!access_ok(ubuf, n) || copy_to_user(ubuf, m->buf + m->from, n) != 0) {
mutex_unlock(&m->lock);
return -EFAULT;
}
} else if (iter) {
n = copy_to_iter(m->buf + m->from, n, iter);
if (n == 0) {
mutex_unlock(&m->lock);
return -EFAULT;
}
}
m->from += n;
m->count -= n;
*ppos = pos + (loff_t)n;
m->read_pos = *ppos;
mutex_unlock(&m->lock);
return (ssize_t)n;
}

static __maybe_unused noinline ssize_t rs_hook_fdinfo_read_iter(
struct kiocb *iocb, struct iov_iter *iter)
{
atomic_long_t *inf = rs_inflight_enter();
bool has_ino = false, handled = false;
u64 spoof_ino = 0;
u32 spoof_mnt = 0;
ssize_t rv;

if (unlikely(iocb && iocb->ki_filp && iter &&
     ((READ_ONCE(spoof_stat) && g_kstat_count > 0) ||
      (READ_ONCE(hide_mounts) && g_mount_hide_count > 0)) &&
     (from_kuid(&init_user_ns, current_uid()) % 100000U) >= 10000U &&
     rs_resolve_fdinfo_spoof(iocb->ki_filp, &has_ino, &spoof_ino, &spoof_mnt))) {
rv = rs_serve_fdinfo_read_common(iocb->ki_filp, NULL, iter,
 iov_iter_count(iter), &iocb->ki_pos,
 has_ino, spoof_ino, spoof_mnt, &handled);
if (handled) {
rs_inflight_exit(inf);
return rv;
}
}
rv = orig_fdinfo_ri(iocb, iter);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline ssize_t rs_hook_fdinfo_read(
struct file *file, char __user *buf, size_t size, loff_t *ppos)
{
atomic_long_t *inf = rs_inflight_enter();
bool has_ino = false, handled = false;
u64 spoof_ino = 0;
u32 spoof_mnt = 0;
ssize_t rv;

if (unlikely(file && ppos && buf &&
     ((READ_ONCE(spoof_stat) && g_kstat_count > 0) ||
      (READ_ONCE(hide_mounts) && g_mount_hide_count > 0)) &&
     (from_kuid(&init_user_ns, current_uid()) % 100000U) >= 10000U &&
     rs_resolve_fdinfo_spoof(file, &has_ino, &spoof_ino, &spoof_mnt))) {
rv = rs_serve_fdinfo_read_common(file, buf, NULL, size, ppos,
 has_ino, spoof_ino, spoof_mnt, &handled);
if (handled) {
rs_inflight_exit(inf);
return rv;
}
}
rv = orig_fdinfo_r(file, buf, size, ppos);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused rs_fop_read_iter_fn rs_cfi_fdinfo_ri_tbl[1] = { rs_hook_fdinfo_read_iter };
static __maybe_unused rs_fop_read_fn rs_cfi_fdinfo_r_tbl[1] = { rs_hook_fdinfo_read };

static void rs_try_install_fdinfo_ops_hook(void)
{
struct file_operations *ops;
rs_fop_read_iter_fn cur_ri = NULL;
rs_fop_read_fn cur_r = NULL;

if (fdinfo_ops_active || rs_resolve_kln() < 0)
return;
ops = (struct file_operations *)rs_call_kln("proc_fdinfo_file_operations");
if (!ops) {
pr_info("rs_vfs: proc_fdinfo_file_operations missing\n");
return;
}
if (copy_from_kernel_nofault(&cur_ri, &ops->read_iter, sizeof(cur_ri)) == 0 && cur_ri) {
#ifdef RS_HAVE_KCFI
u32 k_cfi = 0, m_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_fdinfo_ri_tbl[0]) - 4);
if (copy_from_kernel_nofault(&k_cfi, (const char *)cur_ri - 4, 4) != 0 || k_cfi != m_cfi) {
pr_info("rs_vfs: fdinfo.read_iter cfi mismatch %x != %x\n", k_cfi, m_cfi);
return;
}
#endif
WRITE_ONCE(orig_fdinfo_ri, cur_ri);
smp_wmb();
if (rs_kptr_write_slot((void **)&ops->read_iter, (void *)cur_ri, (void *)rs_hook_fdinfo_read_iter)) {
g_fdinfo_ri_slot = &ops->read_iter;
fdinfo_ops_active = true;
pr_info("rs_vfs: fdinfo.read_iter zero-trap hook active!\n");
}
} else if (copy_from_kernel_nofault(&cur_r, &ops->read, sizeof(cur_r)) == 0 && cur_r) {
#ifdef RS_HAVE_KCFI
u32 k_cfi = 0, m_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_fdinfo_r_tbl[0]) - 4);
if (copy_from_kernel_nofault(&k_cfi, (const char *)cur_r - 4, 4) != 0 || k_cfi != m_cfi)
return;
#endif
WRITE_ONCE(orig_fdinfo_r, cur_r);
smp_wmb();
if (rs_kptr_write_slot((void **)&ops->read, (void *)cur_r, (void *)rs_hook_fdinfo_read)) {
g_fdinfo_r_slot = &ops->read;
fdinfo_ops_active = true;
pr_info("rs_vfs: fdinfo.read zero-trap hook active!\n");
}
}
}


#if defined(RS_HAVE_STATMOUNT) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static const struct rs_mount_hide *rs_find_mount_hide_by_id64(u64 id64)
{
int i;

if (!id64 || !g_mount_hides || g_mount_hide_count <= 0)
return NULL;
for (i = 0; i < g_mount_hide_count; i++) {
if (g_mount_hides[i].hide_mnt_id64 == id64)
return &g_mount_hides[i];
}
return NULL;
}

static const struct rs_mount_hide *rs_find_mount_hide_by_old32(u32 id32)
{
int i;

if (!id32 || !g_mount_hides || g_mount_hide_count <= 0)
return NULL;
for (i = 0; i < g_mount_hide_count; i++) {
if (g_mount_hides[i].hide_mnt_id == id32)
return &g_mount_hides[i];
}
return NULL;
}

static bool rs_statmount_str_is_hidden(const char *s, size_t max_len,
       const char *fs, const char *mp, const char *opts)
{
(void)s;
(void)max_len;
if (mp && mp[0] == '/') {
if (strncmp(mp, "/data/adb/modules", 17) == 0 ||
    strncmp(mp, "/data/adb/.rs", 13) == 0)
return true;
if (fs && strcmp(fs, "overlay") == 0 && rs_match_mount_hide(mp, strlen(mp)))
return true;
}
if (opts && opts[0]) {
if (strstr(opts, "/data/adb") || strstr(opts, "lowerdir=/data/"))
return true;
}
return false;
}

static __maybe_unused noinline long rs_hook_sys_statmount(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
const struct mnt_id_req __user *ureq;
struct mnt_id_req kreq;
void __user *ubuf;
size_t bufsize;
long rv;

if (unlikely(!READ_ONCE(hide_mounts) || !regs || !in_task() || !current->mm ||
     (from_kuid(&init_user_ns, current_uid()) % 100000U) < 10000U)) {
rv = orig_sys_sm(regs);
rs_inflight_exit(inf);
return rv;
}

ureq = (const struct mnt_id_req __user *)regs->regs[0];
ubuf = (void __user *)regs->regs[1];
bufsize = (size_t)regs->regs[2];
if (ureq && copy_from_user(&kreq, ureq, sizeof(kreq)) == 0) {
if (rs_find_mount_hide_by_id64(kreq.mnt_id)) {
atomic_inc(&hit_mount);
rs_inflight_exit(inf);
return -ENOENT;
}
}

rv = orig_sys_sm(regs);
if (rv == 0 && ubuf && bufsize >= sizeof(struct statmount)) {
size_t csz = min_t(size_t, bufsize, 4096U);
struct statmount *ksm = kvmalloc(csz, GFP_KERNEL);

if (ksm && copy_from_user(ksm, ubuf, csz) == 0) {
size_t str_cap = (csz > offsetof(struct statmount, str))
 ? (csz - offsetof(struct statmount, str)) : 0;
const char *fs = NULL, *mp = NULL, *opts = NULL;
bool hide_it = false;

if ((ksm->mask & STATMOUNT_FS_TYPE) && ksm->fs_type < str_cap)
fs = ksm->str + ksm->fs_type;
if ((ksm->mask & STATMOUNT_MNT_POINT) && ksm->mnt_point < str_cap)
mp = ksm->str + ksm->mnt_point;
#if defined(RS_STATMOUNT_HAS_OPTS) && defined(STATMOUNT_MNT_OPTS)
if ((ksm->mask & STATMOUNT_MNT_OPTS) && ksm->mnt_opts < str_cap)
opts = ksm->str + ksm->mnt_opts;
#endif
if (rs_find_mount_hide_by_old32(ksm->mnt_id_old) ||
    rs_find_mount_hide_by_id64(ksm->mnt_id) ||
    rs_statmount_str_is_hidden(ksm->str, str_cap, fs, mp, opts)) {
hide_it = true;
} else if (ksm->mask & STATMOUNT_MNT_BASIC) {
const struct rs_mount_hide *pmh =
rs_find_mount_hide_by_id64(ksm->mnt_parent_id);

if (!pmh)
pmh = rs_find_mount_hide_by_old32(ksm->mnt_parent_id_old);
if (pmh && pmh->spoof_mnt_id) {
ksm->mnt_parent_id_old = pmh->spoof_mnt_id;
if (pmh->spoof_mnt_id64)
ksm->mnt_parent_id = pmh->spoof_mnt_id64;
(void)copy_to_user(ubuf, ksm, sizeof(*ksm));
atomic_inc(&hit_mount);
}
}
if (hide_it) {
kvfree(ksm);
atomic_inc(&hit_mount);
rs_inflight_exit(inf);
return -ENOENT;
}
}
kvfree(ksm);
}
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline long rs_hook_sys_listmount(const struct pt_regs *regs)
{
atomic_long_t *inf = rs_inflight_enter();
const struct mnt_id_req __user *ureq;
struct mnt_id_req kreq;
u64 __user *uids;
size_t nr;
long rv;

if (unlikely(!READ_ONCE(hide_mounts) || g_mount_hide_count <= 0 ||
     !regs || !in_task() || !current->mm ||
     (from_kuid(&init_user_ns, current_uid()) % 100000U) < 10000U)) {
rv = orig_sys_lm(regs);
rs_inflight_exit(inf);
return rv;
}

ureq = (const struct mnt_id_req __user *)regs->regs[0];
uids = (u64 __user *)regs->regs[1];
nr = (size_t)regs->regs[2];
if (ureq && copy_from_user(&kreq, ureq, sizeof(kreq)) == 0) {
if (rs_find_mount_hide_by_id64(kreq.mnt_id)) {
atomic_inc(&hit_mount);
rs_inflight_exit(inf);
return -ENOENT;
}
}

rv = orig_sys_lm(regs);
if (rv > 0 && uids && nr > 0) {
size_t cnt = min_t(size_t, (size_t)rv, min_t(size_t, nr, 4096U));
u64 *kbuf = kvmalloc(cnt * sizeof(u64), GFP_KERNEL);

if (kbuf && copy_from_user(kbuf, uids, cnt * sizeof(u64)) == 0) {
size_t i, out_c = 0;

for (i = 0; i < cnt; i++) {
if (rs_find_mount_hide_by_id64(kbuf[i]))
continue;
kbuf[out_c++] = kbuf[i];
}
if (out_c != cnt) {
if (out_c > 0 &&
    copy_to_user(uids, kbuf, out_c * sizeof(u64)) != 0) {
kvfree(kbuf);
rs_inflight_exit(inf);
return -EFAULT;
}
atomic_inc(&hit_mount);
rv = (long)out_c;
}
}
kvfree(kbuf);
}
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused rs_syscall_fn rs_cfi_statmnt_tbl[2] = {
rs_hook_sys_statmount,
rs_hook_sys_listmount,
};

static void rs_try_install_sct_statmount_hooks(void)
{
rs_syscall_fn *sct;

if (rs_resolve_kln() < 0)
return;
sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
if (!sct)
return;
if (!sct_sm_active &&
    rs_install_one_sct(sct, __NR_statmount, "__arm64_sys_statmount",
       rs_hook_sys_statmount, READ_ONCE(rs_cfi_statmnt_tbl[0]),
       &orig_sys_sm, &g_sct_sm_slot)) {
sct_sm_active = true;
pr_info("rs_vfs: sct_statmount active!\n");
}
if (!sct_lm_active &&
    rs_install_one_sct(sct, __NR_listmount, "__arm64_sys_listmount",
       rs_hook_sys_listmount, READ_ONCE(rs_cfi_statmnt_tbl[1]),
       &orig_sys_lm, &g_sct_lm_slot)) {
sct_lm_active = true;
pr_info("rs_vfs: sct_listmount active!\n");
}
}
#else
static inline void rs_try_install_sct_statmount_hooks(void) {}
#endif

static void rs_try_install_sct_stat_hooks(void)
{
rs_syscall_fn *sct;

if (rs_resolve_kln() < 0)
return;
sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
if (!sct)
return;

if (!sct_nfa_active &&
    rs_install_one_sct(sct, __NR_newfstatat, "__arm64_sys_newfstatat",
       rs_hook_sys_newfstatat, READ_ONCE(rs_cfi_stat_tbl[0]),
       &orig_sys_nfa, &g_sct_nfa_slot)) {
sct_nfa_active = true;
pr_info("rs_vfs: sct_nfa active!\n");
}
if (!sct_stx_active &&
	    rs_install_one_sct(sct, __NR_statx, "__arm64_sys_statx",
			       rs_hook_sys_statx, READ_ONCE(rs_cfi_stat_tbl[1]),
			       &orig_sys_stx, &g_sct_stx_slot)) {
		sct_stx_active = true;
		pr_info("rs_vfs: sct_stx active!\n");
	}
	if (!sct_fstat_active &&
	    rs_install_one_sct(sct, __NR_fstat, "__arm64_sys_newfstat",
			       rs_hook_sys_fstat, READ_ONCE(rs_cfi_stat_tbl[2]),
			       &orig_sys_fstat, &g_sct_fstat_slot)) {
		sct_fstat_active = true;
		pr_info("rs_vfs: sct_fstat active!\n");
	}
}

static void rs_try_install_sct_prio_hooks(void)
{
	rs_syscall_fn *sct;
	unsigned int mask = READ_ONCE(sct_mask);

	if (rs_resolve_kln() < 0)
		return;
	rs_resolve_sync_rcu_tasks();
	sct = (rs_syscall_fn *)rs_call_kln("sys_call_table");
	if (!sct)
		return;

	if (!sct_gp_active && (mask & RS_SCT_GP)) {
		rs_syscall_fn want_fn = rs_hook_sys_getpriority;
		bool got = false, fast = false;
#ifdef RS_HAVE_PRIO_STUB
		if (p_sync_rcu_tasks) {
			got = rs_install_one_sct(sct, __NR_getpriority, "__arm64_sys_getpriority",
						 rs_stub_sys_getpriority, READ_ONCE(rs_cfi_stub_tbl[0]),
						 &orig_sys_gp, &g_sct_gp_slot);
			if (got) {
				want_fn = rs_stub_sys_getpriority;
				fast = true;
			}
		}
#endif
		if (!got)
			got = rs_install_one_sct(sct, __NR_getpriority, "__arm64_sys_getpriority",
						 rs_hook_sys_getpriority, READ_ONCE(rs_cfi_prio_tbl[0]),
						 &orig_sys_gp, &g_sct_gp_slot);
		if (got) {
			g_sct_gp_hook = want_fn;
			g_prio_fast_gp = fast;
			sct_gp_active = true;
			pr_info("rs_vfs: sct_gp active (fast=%d)!\n", fast ? 1 : 0);
		}
	}
	if (!sct_sp_active && (mask & RS_SCT_SP)) {
		rs_syscall_fn want_fn = rs_hook_sys_setpriority;
		bool got = false, fast = false;
#ifdef RS_HAVE_PRIO_STUB
		if (p_sync_rcu_tasks) {
			got = rs_install_one_sct(sct, __NR_setpriority, "__arm64_sys_setpriority",
						 rs_stub_sys_setpriority, READ_ONCE(rs_cfi_stub_tbl[1]),
						 &orig_sys_sp, &g_sct_sp_slot);
			if (got) {
				want_fn = rs_stub_sys_setpriority;
				fast = true;
			}
		}
#endif
		if (!got)
			got = rs_install_one_sct(sct, __NR_setpriority, "__arm64_sys_setpriority",
						 rs_hook_sys_setpriority, READ_ONCE(rs_cfi_prio_tbl[1]),
						 &orig_sys_sp, &g_sct_sp_slot);
		if (got) {
			g_sct_sp_hook = want_fn;
			g_prio_fast_sp = fast;
			sct_sp_active = true;
			pr_info("rs_vfs: sct_sp active (fast=%d)!\n", fast ? 1 : 0);
		}
	}
	if (!sct_io_active && (mask & RS_SCT_IO)) {
		rs_syscall_fn want_fn = rs_hook_sys_ioprio_get;
		bool got = false, fast = false;
#ifdef RS_HAVE_PRIO_STUB
		if (p_sync_rcu_tasks) {
			got = rs_install_one_sct(sct, __NR_ioprio_get, "__arm64_sys_ioprio_get",
						 rs_stub_sys_ioprio_get, READ_ONCE(rs_cfi_stub_tbl[2]),
						 &orig_sys_io, &g_sct_io_slot);
			if (got) {
				want_fn = rs_stub_sys_ioprio_get;
				fast = true;
			}
		}
#endif
		if (!got)
			got = rs_install_one_sct(sct, __NR_ioprio_get, "__arm64_sys_ioprio_get",
						 rs_hook_sys_ioprio_get, READ_ONCE(rs_cfi_prio_tbl[2]),
						 &orig_sys_io, &g_sct_io_slot);
		if (got) {
			g_sct_io_hook = want_fn;
			g_prio_fast_io = fast;
			sct_io_active = true;
			pr_info("rs_vfs: sct_io active (fast=%d)!\n", fast ? 1 : 0);
		}
	}
}
#else
static bool rs_try_install_sct_fa_hook(void) { return false; }
static void rs_try_install_sct_prio_hooks(void) {}
static void rs_try_install_sct_stat_hooks(void) {}
static void rs_try_install_sct_open_hook(void) {}
static void rs_try_install_sct_statfs_hook(void) {}
static void rs_try_install_sct_fstatfs_hook(void) {}
static void rs_try_install_sct_gd64_hook(void) {}
static inline void rs_probe_mnt_id_offset(void) {}
static void rs_try_install_sct_readlink_hook(void) {}
static inline void rs_try_install_sct_xattr_hooks(void) {}
static inline void rs_try_install_sct_zw_path_hooks(void) {}
static inline void rs_try_install_fdinfo_ops_hook(void) {}
static inline void rs_try_install_sct_statmount_hooks(void) {}
static inline void rs_call_sync_rcu_tasks(void) {}
#endif

static struct kprobe kp_open;
static struct kprobe kp_lookup;
static struct kprobe kp_exec;
static struct kretprobe rp_getname;
static struct kretprobe rp_fa;
static struct kretprobe rp_fa2;
static struct kretprobe rp_getprio;
static struct kretprobe rp_setprio;
static struct kretprobe rp_ioprio;
static struct kretprobe rp_fstatat;
static struct kretprobe rp_fstat;
static struct kretprobe rp_statx;
static struct kretprobe rp_readlinkat;
static struct kretprobe rp_vfs_statfs;
static struct kretprobe rp_mountinfo;
static struct kretprobe rp_vfsmnt;
static struct kretprobe rp_vfsstat;
static struct kretprobe rp_show_map;
static struct kretprobe rp_show_smap;

static int rp_prio_entry_common(struct pt_regs *regs, int want_which)
{
const struct rs_su_cfg *su_cfg = rcu_dereference_raw(g_su_cfg);
const struct rs_hide_uid_cfg *h_cfg = rcu_dereference_raw(g_hide_uid_cfg);
const struct pt_regs *uregs;
u32 caller, i;
int which;
s32 who;

if (!h_cfg || h_cfg->uid_count == 0 || !in_task() || !current->mm)
return 1;
caller = from_kuid(&init_user_ns, current_uid());
if ((caller % 100000U) < 10000U)
return 1;
if (rs_uid_in_hide_cfg(h_cfg, caller))
return 1;
if (su_cfg) {
for (i = 0; i < su_cfg->uid_count; i++) {
if (su_cfg->uids[i] == caller)
return 1;
}
}
uregs = (const struct pt_regs *)regs->regs[0];
if (!uregs)
return 1;
which = (int)uregs->regs[0];
who = (s32)uregs->regs[1];
if (which != want_which || who <= 0 || (u32)who == caller)
return 1;
return rs_uid_in_hide_cfg(h_cfg, (u32)who) ? 0 : 1;
}

static int rp_getprio_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
return rp_prio_entry_common(regs, RS_PRIO_USER);
}

static int rp_ioprio_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
return rp_prio_entry_common(regs, RS_IOPRIO_WHO_USER);
}

static int rp_esrch_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
regs->regs[0] = (u64)(long)(-ESRCH);
atomic_inc(&hit_hide_uid);
return 0;
}

static inline u32 rs_kstat_hash(u64 dev, u64 ino)
{
u64 v = ino ^ (dev * 0x9e3779b97f4a7c15ULL);
v ^= v >> 32;
v *= 0xff51afd7ed558ccdULL;
return (u32)((v ^ (v >> 32)) & g_kstat_mask);
}

static const struct rs_kstat_entry *rs_kstat_lookup(u64 enc_dev, u64 ino)
{
const struct rs_kstat_entry *ks;
u32 b;

if (!g_kstat_buckets || g_kstat_count <= 0)
return NULL;
b = rs_kstat_hash(enc_dev, ino);
for (ks = g_kstat_buckets[b]; ks; ks = ks->next) {
if (ks->match_ino == ino && ks->match_dev == enc_dev)
return ks;
}
return NULL;
}

static int rs_stat_entry_common(struct kretprobe_instance *ri, struct pt_regs *regs, int ubuf_idx)
{
struct rs_stat_data *d = (struct rs_stat_data *)ri->data;
const struct pt_regs *uregs;

d->ubuf = NULL;
if (!READ_ONCE(spoof_stat) || g_kstat_count <= 0 || !in_task() || !current->mm)
return 1;
uregs = (const struct pt_regs *)regs->regs[0];
if (!uregs)
return 1;
d->ubuf = (void __user *)uregs->regs[ubuf_idx];
return d->ubuf ? 0 : 1;
}

static int rp_fstatat_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
return rs_stat_entry_common(ri, regs, 2);
}

static int rp_fstat_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
return rs_stat_entry_common(ri, regs, 1);
}

static int rp_statx_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rs_stat_data *d = (struct rs_stat_data *)ri->data;
	const struct pt_regs *uregs;
	bool want_kstat = READ_ONCE(spoof_stat) && g_kstat_count > 0;
	bool want_mntid = READ_ONCE(hide_mounts) && g_mount_hide_count > 0;

	d->ubuf = NULL;
	if ((!want_kstat && !want_mntid) || !in_task() || !current->mm)
		return 1;
	uregs = (const struct pt_regs *)regs->regs[0];
	if (!uregs)
		return 1;
	d->ubuf = (void __user *)uregs->regs[4];
	return d->ubuf ? 0 : 1;
}

static int rp_stat_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_stat_data *d = (struct rs_stat_data *)ri->data;
struct stat st;
const struct rs_kstat_entry *ks;
unsigned long not_copied;

if (regs_return_value(regs) != 0 || !d->ubuf || !access_ok(d->ubuf, sizeof(st)))
return 0;
pagefault_disable();
not_copied = raw_copy_from_user(&st, d->ubuf, sizeof(st));
pagefault_enable();
if (not_copied != 0)
return 0;
ks = rs_kstat_lookup((u64)st.st_dev, (u64)st.st_ino);
if (!ks)
return 0;

st.st_dev = (unsigned long)new_encode_dev((dev_t)ks->spoof_dev);
st.st_ino = (unsigned long)ks->spoof_ino;
st.st_uid = ks->spoof_uid;
st.st_gid = ks->spoof_gid;
if (ks->blksize)
st.st_blksize = (int)ks->blksize;
st.st_atime = (long)ks->atime.tv_sec;
st.st_atime_nsec = (unsigned long)ks->atime.tv_nsec;
st.st_mtime = (long)ks->mtime.tv_sec;
st.st_mtime_nsec = (unsigned long)ks->mtime.tv_nsec;
st.st_ctime = (long)ks->ctime.tv_sec;
st.st_ctime_nsec = (unsigned long)ks->ctime.tv_nsec;

pagefault_disable();
not_copied = raw_copy_to_user(d->ubuf, &st, sizeof(st));
pagefault_enable();
if (not_copied == 0)
atomic_inc(&hit_kstat);
return 0;
}

static int rp_statx_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rs_stat_data *d = (struct rs_stat_data *)ri->data;
	struct statx stx;
	const struct rs_kstat_entry *ks = NULL;
	unsigned long not_copied;
	bool dirty = false;

	if (regs_return_value(regs) != 0 || !d->ubuf || !access_ok(d->ubuf, sizeof(stx)))
		return 0;
	pagefault_disable();
	not_copied = raw_copy_from_user(&stx, d->ubuf, sizeof(stx));
	pagefault_enable();
	if (not_copied != 0)
		return 0;

	if (READ_ONCE(spoof_stat) && g_kstat_count > 0) {
		u64 cur_dev = (u64)new_encode_dev(MKDEV(stx.stx_dev_major, stx.stx_dev_minor));

		ks = rs_kstat_lookup(cur_dev, stx.stx_ino);
		if (ks) {
			stx.stx_dev_major = MAJOR((dev_t)ks->spoof_dev);
			stx.stx_dev_minor = MINOR((dev_t)ks->spoof_dev);
			stx.stx_ino = ks->spoof_ino;
			stx.stx_uid = ks->spoof_uid;
			stx.stx_gid = ks->spoof_gid;
			if (ks->blksize)
				stx.stx_blksize = ks->blksize;
			stx.stx_atime.tv_sec = ks->atime.tv_sec;
			stx.stx_atime.tv_nsec = (u32)ks->atime.tv_nsec;
			stx.stx_mtime.tv_sec = ks->mtime.tv_sec;
			stx.stx_mtime.tv_nsec = (u32)ks->mtime.tv_nsec;
			stx.stx_ctime.tv_sec = ks->ctime.tv_sec;
			stx.stx_ctime.tv_nsec = (u32)ks->ctime.tv_nsec;
			if (ks->has_btime) {
				stx.stx_btime.tv_sec = ks->btime.tv_sec;
				stx.stx_btime.tv_nsec = (u32)ks->btime.tv_nsec;
			}
			dirty = true;
		}
	}

#ifdef STATX_MNT_ID
	if (READ_ONCE(hide_mounts) && g_mount_hide_count > 0 && g_mount_hides &&
	    (stx.stx_mask & STATX_MNT_ID) && stx.stx_mnt_id > 0) {
		int mi;

		for (mi = 0; mi < g_mount_hide_count; mi++) {
			const struct rs_mount_hide *mh = &g_mount_hides[mi];

			if (mh->hide_mnt_id && mh->spoof_mnt_id &&
			    stx.stx_mnt_id == (u64)mh->hide_mnt_id) {
				stx.stx_mnt_id = (u64)mh->spoof_mnt_id;
				dirty = true;
				break;
			}
		}
	}
#endif

	if (!dirty)
		return 0;
	pagefault_disable();
	not_copied = raw_copy_to_user(d->ubuf, &stx, sizeof(stx));
	pagefault_enable();
	if (not_copied == 0)
		atomic_inc(&hit_kstat);
	return 0;
}

static const struct rs_kstat_entry *rs_lookup_fd_target(unsigned int target_fd)
{
struct files_struct *files;
struct fdtable *fdt;
struct file *f = NULL;
const struct rs_kstat_entry *ks = NULL;

if (!in_task() || !current->files)
return NULL;
files = current->files;
spin_lock(&files->file_lock);
fdt = files_fdtable(files);
if (target_fd < fdt->max_fds)
f = rcu_dereference_protected(fdt->fd[target_fd],
      lockdep_is_held(&files->file_lock));
if (f) {
struct inode *in = file_inode(f);

if (in && in->i_sb)
ks = rs_kstat_lookup((u64)new_encode_dev(in->i_sb->s_dev),
     (u64)in->i_ino);
}
spin_unlock(&files->file_lock);
return ks;
}

static bool rs_parse_proc_fd_path(const char *norm, size_t nlen, unsigned int *fd_out)
{
const char *p, *slash;
char pid_tok[24];
size_t plen;
u32 val = 0;

if (nlen < 11 || strncmp(norm, "/proc/", 6) != 0)
return false;
p = norm + 6;
slash = strchr(p, '/');
if (!slash)
return false;
plen = (size_t)(slash - p);
if (plen == 0 || plen >= sizeof(pid_tok))
return false;
memcpy(pid_tok, p, plen);
pid_tok[plen] = '\0';

if (strcmp(pid_tok, "self") != 0 && strcmp(pid_tok, "thread-self") != 0) {
if (kstrtou32(pid_tok, 10, &val) != 0 ||
    (val != (u32)current->tgid && val != (u32)current->pid))
return false;
}

if (strncmp(slash, "/fd/", 4) != 0)
return false;
p = slash + 4;
if (!p[0] || strchr(p, '/'))
return false;
return kstrtou32(p, 10, &val) == 0 ? (*fd_out = val, true) : false;
}

static bool rs_parse_proc_map_files(const char *norm, size_t nlen,
				    unsigned long *start_out, unsigned long *end_out)
{
	const char *p, *slash, *dash;
	char pid_tok[24], s_tok[24], e_tok[24];
	size_t plen, slen, elen;
	u32 pid_val = 0;

	if (nlen < 20 || strncmp(norm, "/proc/", 6) != 0)
		return false;
	p = norm + 6;
	slash = strchr(p, '/');
	if (!slash)
		return false;
	plen = (size_t)(slash - p);
	if (plen == 0 || plen >= sizeof(pid_tok))
		return false;
	memcpy(pid_tok, p, plen);
	pid_tok[plen] = '\0';
	if (strcmp(pid_tok, "self") != 0 && strcmp(pid_tok, "thread-self") != 0) {
		if (kstrtou32(pid_tok, 10, &pid_val) != 0 ||
		    (pid_val != (u32)current->tgid && pid_val != (u32)current->pid))
			return false;
	}
	if (strncmp(slash, "/map_files/", 11) != 0)
		return false;
	p = slash + 11;
	dash = strchr(p, '-');
	if (!dash || strchr(dash + 1, '/'))
		return false;
	slen = (size_t)(dash - p);
	elen = strlen(dash + 1);
	if (slen == 0 || slen >= sizeof(s_tok) || elen == 0 || elen >= sizeof(e_tok))
		return false;
	memcpy(s_tok, p, slen);
	s_tok[slen] = '\0';
	memcpy(e_tok, dash + 1, elen);
	e_tok[elen] = '\0';
	if (kstrtoul(s_tok, 16, start_out) != 0 || kstrtoul(e_tok, 16, end_out) != 0)
		return false;
	return *end_out > *start_out;
}

static const struct rs_kstat_entry *rs_lookup_map_file_target(unsigned long start, unsigned long end)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	const struct rs_kstat_entry *ks = NULL;

	if (!in_task() || !current->mm)
		return NULL;
	mm = current->mm;
	if (!mmap_read_trylock(mm))
		return NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	vma = vma_lookup(mm, start);
#else
	vma = find_vma(mm, start);
#endif
	if (vma && vma->vm_start == start && vma->vm_end == end && vma->vm_file) {
		struct inode *in = file_inode(vma->vm_file);

		if (in && in->i_sb)
			ks = rs_kstat_lookup((u64)new_encode_dev(in->i_sb->s_dev),
					     (u64)in->i_ino);
	}
	mmap_read_unlock(mm);
	return ks;
}

static __maybe_unused const struct rs_kstat_entry *rs_rl_match_proc_target(int dfd, const char __user *upath)
{
	char raw[RS_VFS_MAX_PATH];
	char norm[RS_VFS_MAX_PATH];
	long copied;
	size_t nlen;
	unsigned int target_fd = 0;

	if (!upath || !in_task() || !current->mm)
		return NULL;
	copied = rs_strncpy_user_safe(raw, upath, sizeof(raw) - 1);
	if (copied <= 0)
		return NULL;
	raw[copied < (long)sizeof(raw) ? copied : (long)sizeof(raw) - 1] = '\0';
	nlen = rs_resolve_fn_norm(dfd, raw, norm, sizeof(norm));
	if (rs_parse_proc_fd_path(norm, nlen, &target_fd))
		return rs_lookup_fd_target(target_fd);
	{
		unsigned long mstart = 0, mend = 0;

		if (rs_parse_proc_map_files(norm, nlen, &mstart, &mend))
			return rs_lookup_map_file_target(mstart, mend);
	}
	return NULL;
}

static int rp_readlinkat_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_readlink_data *d = (struct rs_readlink_data *)ri->data;
const struct pt_regs *uregs;
char raw[RS_VFS_MAX_PATH];
char norm[RS_VFS_MAX_PATH];
const char __user *upath;
char __user *ubuf;
int dfd, bufsiz;
long copied;
size_t nlen;
unsigned int target_fd = 0;
const struct rs_kstat_entry *ks;
u32 uid;

d->ks = NULL;
d->ubuf = NULL;
d->bufsiz = 0;

if (!READ_ONCE(spoof_stat) || g_kstat_count <= 0 || !in_task() || !current->mm)
return 1;
uid = from_kuid(&init_user_ns, current_uid());
if ((uid % 100000U) < 10000U)
return 1;

uregs = (const struct pt_regs *)regs->regs[0];
if (!uregs)
return 1;
dfd = (int)uregs->regs[0];
upath = (const char __user *)uregs->regs[1];
ubuf = (char __user *)uregs->regs[2];
bufsiz = (int)uregs->regs[3];
if (!upath || !ubuf || bufsiz <= 0)
return 1;

copied = rs_strncpy_user_safe(raw, upath, sizeof(raw) - 1);
if (copied <= 0)
return 1;
raw[copied < (long)sizeof(raw) ? copied : (long)sizeof(raw) - 1] = '\0';

nlen = rs_resolve_fn_norm(dfd, raw, norm, sizeof(norm));
	if (rs_parse_proc_fd_path(norm, nlen, &target_fd)) {
		ks = rs_lookup_fd_target(target_fd);
	} else {
		unsigned long mstart = 0, mend = 0;

		if (!rs_parse_proc_map_files(norm, nlen, &mstart, &mend))
			return 1;
		ks = rs_lookup_map_file_target(mstart, mend);
	}
if (!ks || ks->orig_src_len == 0)
return 1;

d->ks = ks;
d->ubuf = ubuf;
d->bufsiz = bufsiz;
return 0;
}

static int rp_readlinkat_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_readlink_data *d = (struct rs_readlink_data *)ri->data;
long rv = regs_return_value(regs);
size_t wlen;
unsigned long not_copied;

if (rv <= 0 || !d->ks || !d->ubuf || d->bufsiz <= 0)
return 0;
wlen = min_t(size_t, d->ks->orig_src_len, (size_t)d->bufsiz);
if (!access_ok(d->ubuf, wlen))
return 0;

pagefault_disable();
not_copied = raw_copy_to_user(d->ubuf, d->ks->orig_src, wlen);
pagefault_enable();
if (not_copied == 0) {
regs->regs[0] = (u64)(long)wlen;
atomic_inc(&hit_kstat);
}
return 0;
}

static const struct rs_mount_hide *rs_match_mount_hide(const char *path, size_t plen)
{
int i;

if (!g_mount_hides || g_mount_hide_count <= 0)
return NULL;
for (i = 0; i < g_mount_hide_count; i++) {
const struct rs_mount_hide *mh = &g_mount_hides[i];

if (plen < mh->len)
continue;
if (memcmp(path, mh->path, mh->len) == 0 &&
    (plen == mh->len || path[mh->len] == '/'))
return mh;
}
return NULL;
}

static int rp_vfs_statfs_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_statfs_data *d = (struct rs_statfs_data *)ri->data;
const struct path *path;
struct kstatfs *kbuf;
struct inode *in;
const struct rs_kstat_entry *ks = NULL;
const struct rs_kstatfs_spoof *kfs = NULL;
u32 uid;

d->kfs = NULL;
d->kbuf = NULL;

if (!READ_ONCE(spoof_stat) || !in_task() || !current->mm)
return 1;
if (g_kstat_count <= 0 && g_mount_hide_count <= 0)
return 1;
uid = from_kuid(&init_user_ns, current_uid());
if ((uid % 100000U) < 10000U)
return 1;

path = (const struct path *)regs->regs[0];
kbuf = (struct kstatfs *)regs->regs[1];
if (!path || !path->dentry || !kbuf)
return 1;

in = d_inode(path->dentry);
if (in && in->i_sb && g_kstat_count > 0) {
ks = rs_kstat_lookup((u64)new_encode_dev(in->i_sb->s_dev), (u64)in->i_ino);
if (ks && ks->kfs.valid)
kfs = &ks->kfs;
}

if (!kfs && path->dentry->d_sb &&
    path->dentry->d_sb->s_magic == OVERLAYFS_SUPER_MAGIC &&
    g_mount_hide_count > 0 && p_d_path) {
char pbuf[RS_VFS_MAX_PATH];
char *p = rs_call_d_path(path, pbuf, sizeof(pbuf));

if (!IS_ERR_OR_NULL(p) && p[0] == '/') {
const struct rs_mount_hide *mh = rs_match_mount_hide(p, strlen(p));

if (mh && mh->kfs.valid)
kfs = &mh->kfs;
}
}

if (!kfs)
return 1;

d->kfs = kfs;
d->kbuf = kbuf;
return 0;
}

static int rp_vfs_statfs_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_statfs_data *d = (struct rs_statfs_data *)ri->data;
const struct rs_kstatfs_spoof *s = d->kfs;
struct kstatfs *b = d->kbuf;

if (regs_return_value(regs) != 0 || !s || !b || !s->valid)
return 0;

b->f_type = s->f_type;
b->f_bsize = s->f_bsize;
b->f_blocks = s->f_blocks;
b->f_bfree = s->f_bfree;
b->f_bavail = s->f_bavail;
b->f_files = s->f_files;
b->f_ffree = s->f_ffree;
b->f_fsid = s->f_fsid;
b->f_namelen = s->f_namelen;
b->f_frsize = s->f_frsize;
b->f_flags = s->f_flags;
atomic_inc(&hit_kstat);
return 0;
}

static int rp_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_seq_data *d = (struct rs_seq_data *)ri->data;
struct seq_file *m;
u32 uid;

d->m = NULL;
d->old_count = 0;

if (!READ_ONCE(hide_mounts) || !in_task() || !current->mm)
return 1;
uid = from_kuid(&init_user_ns, current_uid());
if ((uid % 100000U) < 10000U)
return 1;

m = (struct seq_file *)regs->regs[0];
if (!m)
return 1;
d->m = m;
d->old_count = m->count;
return 0;
}

static bool rs_seq_line_is_hidden(const char *line, size_t len)
{
	const char *p, *end, *scan_end;
	bool need_ovl, is_ovl = false;

	if (unlikely(!line || len < 13))
		return false;
	need_ovl = (g_mount_hides && g_mount_hide_count > 0);
	p = line;
	end = line + len;
	scan_end = need_ovl ? (end - 7) : (end - 13);

	while (p <= scan_end) {
		if (*p == '/' && p + 13 <= end && p[1] == 'd' &&
		    memcmp(p, "/data/adb/", 10) == 0) {
			if ((p + 17 <= end && memcmp(p + 10, "modules", 7) == 0) ||
			    memcmp(p + 10, ".rs", 3) == 0)
				return true;
		} else if (need_ovl && !is_ovl && *p == 'o' &&
			   memcmp(p, "overlay", 7) == 0) {
			is_ovl = true;
		}
		p++;
	}
	if (unlikely(is_ovl)) {
		int i;

		for (i = 0; i < g_mount_hide_count; i++) {
			const struct rs_mount_hide *mh = &g_mount_hides[i];
			const char *hit = strnstr(line, mh->path, len);

			if (hit) {
				size_t after = (size_t)(hit - line) + mh->len;

				if ((hit == line || hit[-1] == ' ') &&
				    (after == len || line[after] == ' ' || line[after] == '\n'))
					return true;
			}
		}
	}
	return false;
}

static bool rs_parse_hex_u32(const char **pp, const char *end, u32 *out)
{
const char *p = *pp;
u32 v = 0;
int digits = 0;

while (p < end) {
char c = *p;
u32 d;

if (c >= '0' && c <= '9') d = (u32)(c - '0');
else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
else break;
v = (v << 4) | d;
p++;
digits++;
}
if (digits == 0)
return false;
*pp = p;
*out = v;
return true;
}

static bool rs_parse_dec_u64(const char **pp, const char *end, u64 *out)
{
const char *p = *pp;
u64 v = 0;
int digits = 0;

while (p < end && *p >= '0' && *p <= '9') {
v = v * 10ULL + (u64)(*p - '0');
p++;
digits++;
}
if (digits == 0)
return false;
*pp = p;
*out = v;
return true;
}

static bool rs_rewrite_maps_header(struct seq_file *m, size_t old_count)
{
char *line, *nl;
const char *p, *end, *dev_start;
size_t cur, total_len, hdr_len, tail_len, plen_end, prefix_len, pos;
u32 dmaj = 0, dmin = 0;
u64 ino = 0, enc_dev;
const struct rs_kstat_entry *ks;
bool has_nl, deleted;
char new_hdr[RS_VFS_MAX_PATH + 192];
int i;

if (!m || !m->buf || m->count >= m->size || m->count <= old_count)
return false;
cur = m->count;
line = m->buf + old_count;
total_len = cur - old_count;
nl = memchr(line, '\n', total_len);
has_nl = (nl != NULL);
hdr_len = has_nl ? (size_t)(nl - line + 1) : total_len;
tail_len = total_len - hdr_len;
if (hdr_len < 32)
return false;

p = line;
end = line + hdr_len;
for (i = 0; i < 3; i++) {
while (p < end && *p != ' ' && *p != '\n') p++;
while (p < end && *p == ' ') p++;
if (p >= end)
return false;
}
dev_start = p;
if (!rs_parse_hex_u32(&p, end, &dmaj) || p >= end || *p != ':')
return false;
p++;
if (!rs_parse_hex_u32(&p, end, &dmin))
return false;
while (p < end && *p == ' ') p++;
if (!rs_parse_dec_u64(&p, end, &ino) || ino == 0)
return false;

enc_dev = (u64)new_encode_dev(MKDEV(dmaj, dmin));
ks = rs_kstat_lookup(enc_dev, ino);
if (!ks || ks->orig_src_len == 0)
return false;

plen_end = has_nl ? (hdr_len - 1) : hdr_len;
deleted = (plen_end >= 10 && memcmp(line + plen_end - 10, " (deleted)", 10) == 0);

prefix_len = (size_t)(dev_start - line);
if (prefix_len + 128 + ks->orig_src_len + 16 >= sizeof(new_hdr))
return false;
memcpy(new_hdr, line, prefix_len);
pos = prefix_len;
pos += (size_t)scnprintf(new_hdr + pos, sizeof(new_hdr) - pos,
 "%02x:%02x %llu",
 MAJOR((dev_t)ks->spoof_dev),
 MINOR((dev_t)ks->spoof_dev),
 (unsigned long long)ks->spoof_ino);
if (pos < 73) {
while (pos < 73 && pos + 1 < sizeof(new_hdr))
new_hdr[pos++] = ' ';
} else if (pos + 1 < sizeof(new_hdr)) {
new_hdr[pos++] = ' ';
}
memcpy(new_hdr + pos, ks->orig_src, ks->orig_src_len);
pos += ks->orig_src_len;
if (deleted) {
memcpy(new_hdr + pos, " (deleted)", 10);
pos += 10;
}
if (has_nl)
new_hdr[pos++] = '\n';

if (old_count + pos + tail_len > m->size) {
m->count = m->size;
return true;
}
if (tail_len > 0 && pos != hdr_len)
memmove(m->buf + old_count + pos, m->buf + old_count + hdr_len, tail_len);
memcpy(m->buf + old_count, new_hdr, pos);
m->count = old_count + pos + tail_len;
atomic_inc(&hit_kstat);
return true;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static __maybe_unused noinline int rs_hook_m_show(struct seq_file *m, void *v)
{
	atomic_long_t *inf = rs_inflight_enter();
	size_t old_count;
	int rv;

	if (unlikely(!READ_ONCE(hide_mounts) || !m || !in_task() || !current->mm ||
		     (from_kuid(&init_user_ns, current_uid()) % 100000U) < 10000U)) {
		rv = orig_m_show(m, v);
		rs_inflight_exit(inf);
		return rv;
	}
	old_count = m->count;
	rv = orig_m_show(m, v);
	if (likely(rv == 0 && m->buf)) {
		size_t cur = min_t(size_t, m->count, m->size);

		if (likely(cur > old_count) &&
		    unlikely(rs_seq_line_is_hidden(m->buf + old_count, cur - old_count))) {
			m->count = old_count;
			atomic_inc(&hit_mount);
		}
	}
	rs_inflight_exit(inf);
	return rv;
}

static __maybe_unused rs_seq_show_fn rs_cfi_mshow_tbl[1] = {
	rs_hook_m_show,
};

static bool rs_try_install_mnt_ops_hook(void)
{
	struct seq_operations *ops;
	void *cur_start = NULL, *cur_stop = NULL, *cur_next = NULL;
	rs_seq_show_fn cur_show = NULL;

	if (mnt_ops_active || rs_resolve_kln() < 0)
		return mnt_ops_active;
	ops = (struct seq_operations *)rs_call_kln("mounts_op");
	if (!ops) {
		pr_info("rs_vfs: mounts_op missing, fallback to kretprobe\n");
		return false;
	}
	if (copy_from_kernel_nofault(&cur_start, &ops->start, sizeof(cur_start)) != 0 ||
	    copy_from_kernel_nofault(&cur_stop, &ops->stop, sizeof(cur_stop)) != 0 ||
	    copy_from_kernel_nofault(&cur_next, &ops->next, sizeof(cur_next)) != 0 ||
	    copy_from_kernel_nofault(&cur_show, &ops->show, sizeof(cur_show)) != 0 ||
	    !cur_start || !cur_stop || !cur_next || !cur_show) {
		pr_info("rs_vfs: mounts_op slots unreadable\n");
		return false;
	}
#ifdef RS_HAVE_KCFI
	{
		u32 k_cfi = 0, m_cfi = 0;

		if (copy_from_kernel_nofault(&k_cfi, (const char *)cur_show - 4, 4) != 0)
			return false;
		m_cfi = *(const u32 *)((const char *)READ_ONCE(rs_cfi_mshow_tbl[0]) - 4);
		if (k_cfi != m_cfi) {
			pr_info("rs_vfs: mounts_op.show cfi mismatch k=%08x m=%08x\n", k_cfi, m_cfi);
			return false;
		}
	}
#endif
	WRITE_ONCE(orig_m_show, cur_show);
	smp_wmb();
	if (!rs_kptr_write_slot((void **)&ops->show, (void *)cur_show, (void *)rs_hook_m_show))
		return false;
	g_mounts_show_slot = &ops->show;
	mnt_ops_active = true;
	pr_info("rs_vfs: mounts_op.show zero-trap hook active!\n");
	return true;
}

static __maybe_unused noinline int rs_hook_maps_show(struct seq_file *m, void *v)
{
atomic_long_t *inf = rs_inflight_enter();
size_t old_count;
int rv;

if (unlikely(!READ_ONCE(spoof_stat) || g_kstat_count <= 0 || !m ||
     !in_task() || !current->mm ||
     (from_kuid(&init_user_ns, current_uid()) % 100000U) < 10000U)) {
rv = orig_maps_show(m, v);
rs_inflight_exit(inf);
return rv;
}
old_count = m->count;
rv = orig_maps_show(m, v);
if (likely(rv == 0))
(void)rs_rewrite_maps_header(m, old_count);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused noinline int rs_hook_smaps_show(struct seq_file *m, void *v)
{
atomic_long_t *inf = rs_inflight_enter();
size_t old_count;
int rv;

if (unlikely(!READ_ONCE(spoof_stat) || g_kstat_count <= 0 || !m ||
     !in_task() || !current->mm ||
     (from_kuid(&init_user_ns, current_uid()) % 100000U) < 10000U)) {
rv = orig_smaps_show(m, v);
rs_inflight_exit(inf);
return rv;
}
old_count = m->count;
rv = orig_smaps_show(m, v);
if (likely(rv == 0))
(void)rs_rewrite_maps_header(m, old_count);
rs_inflight_exit(inf);
return rv;
}

static __maybe_unused rs_seq_show_fn rs_cfi_maps_tbl[2] = {
rs_hook_maps_show,
rs_hook_smaps_show,
};

static bool rs_install_seq_show_ops(const char *sym, rs_seq_show_fn hook_fn,
    rs_seq_show_fn cfi_ref,
    rs_seq_show_fn *orig_out,
    rs_seq_show_fn **slot_out)
{
struct seq_operations *ops;
void *cur_start = NULL, *cur_stop = NULL, *cur_next = NULL;
rs_seq_show_fn cur_show = NULL;

if (rs_resolve_kln() < 0)
return false;
ops = (struct seq_operations *)rs_call_kln(sym);
if (!ops)
return false;
if (copy_from_kernel_nofault(&cur_start, &ops->start, sizeof(cur_start)) != 0 ||
    copy_from_kernel_nofault(&cur_stop, &ops->stop, sizeof(cur_stop)) != 0 ||
    copy_from_kernel_nofault(&cur_next, &ops->next, sizeof(cur_next)) != 0 ||
    copy_from_kernel_nofault(&cur_show, &ops->show, sizeof(cur_show)) != 0 ||
    !cur_start || !cur_stop || !cur_next || !cur_show)
return false;
#ifdef RS_HAVE_KCFI
{
u32 k_cfi = 0, m_cfi = 0;

if (copy_from_kernel_nofault(&k_cfi, (const char *)cur_show - 4, 4) != 0)
return false;
m_cfi = *(const u32 *)((const char *)cfi_ref - 4);
if (k_cfi != m_cfi) {
pr_info("rs_vfs: %s.show cfi mismatch k=%08x m=%08x\n", sym, k_cfi, m_cfi);
return false;
}
}
#endif
WRITE_ONCE(*orig_out, cur_show);
smp_wmb();
if (!rs_kptr_write_slot((void **)&ops->show, (void *)cur_show, (void *)hook_fn))
return false;
*slot_out = &ops->show;
pr_info("rs_vfs: %s.show zero-trap hook active!\n", sym);
return true;
}

static void rs_try_install_maps_ops_hooks(void)
{
if (!maps_ops_active &&
    rs_install_seq_show_ops("proc_pid_maps_op", rs_hook_maps_show,
    READ_ONCE(rs_cfi_maps_tbl[0]),
    &orig_maps_show, &g_maps_show_slot))
maps_ops_active = true;
if (!smaps_ops_active &&
    rs_install_seq_show_ops("proc_pid_smaps_op", rs_hook_smaps_show,
    READ_ONCE(rs_cfi_maps_tbl[1]),
    &orig_smaps_show, &g_smaps_show_slot))
smaps_ops_active = true;
}
#else
static inline bool rs_try_install_mnt_ops_hook(void) { return false; }
static inline void rs_try_install_maps_ops_hooks(void) {}
#endif

static int rp_seq_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
struct rs_seq_data *d = (struct rs_seq_data *)ri->data;
struct seq_file *m = d->m;
size_t cur, len;

if (!m || !m->buf || regs_return_value(regs) != 0)
return 0;
cur = min_t(size_t, m->count, m->size);
if (cur <= d->old_count)
return 0;
len = cur - d->old_count;
if (rs_seq_line_is_hidden(m->buf + d->old_count, len)) {
m->count = d->old_count;
atomic_inc(&hit_mount);
}
return 0;
}

static int rp_maps_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rs_seq_data *d = (struct rs_seq_data *)ri->data;
	struct seq_file *m;
	u32 uid;

	d->m = NULL;
	d->old_count = 0;
	if (!READ_ONCE(spoof_stat) || g_kstat_count <= 0 || !in_task() || !current->mm)
		return 1;
	uid = from_kuid(&init_user_ns, current_uid());
	if ((uid % 100000U) < 10000U)
		return 1;
	m = (struct seq_file *)regs->regs[0];
	if (!m)
		return 1;
	d->m = m;
	d->old_count = m->count;
	return 0;
}

static int rp_maps_seq_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rs_seq_data *d = (struct rs_seq_data *)ri->data;

	if (d->m && regs_return_value(regs) == 0)
		(void)rs_rewrite_maps_header(d->m, d->old_count);
	return 0;
}

static struct kprobe kp_se = {
.symbol_name = "security_context_to_sid_core",
.pre_handler = kp_se_pre,
};
static struct kretprobe rp_swa = {
.kp.symbol_name = "sel_write_access",
.entry_handler = rp_swa_entry,
.handler = rp_swa_ret,
.data_size = sizeof(struct rs_swa_data),
.maxactive = 256,
};

static bool rs_su_is_active_locked(void)
{
const struct rs_su_cfg *cfg = rcu_dereference_protected(
g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));

return cfg && cfg->uid_count > 0 && cfg->target_len > 0;
}

static bool rs_hide_uid_is_active_locked(void)
{
const struct rs_hide_uid_cfg *cfg = rcu_dereference_protected(
g_hide_uid_cfg, lockdep_is_held(&g_su_cfg_mutex));

return cfg && cfg->uid_count > 0;
}

static bool rs_root_is_active_locked(void)
{
const struct rs_root_cfg *rcfg = rcu_dereference_protected(
g_root_cfg, lockdep_is_held(&g_su_cfg_mutex));

return rcfg && (rcfg->su_len > 0 || rcfg->rp_len > 0);
}

static int rs_sync_su_probes_locked(void)
{
bool su_on = rs_su_is_active_locked() || rs_root_is_active_locked();
bool hide_uid_on = rs_hide_uid_is_active_locked();
bool has_vfs_open = (g_open_rule_count > 0) || (g_rm_dir_count > 0);
bool zw_on = READ_ONCE(hide_zw);
bool vfs_sct_want = READ_ONCE(vfs_sct) && has_vfs_open;
	bool need_path_sct = zw_on || su_on || vfs_sct_want;
bool allow_sct = (READ_ONCE(sct_mask) != 0);
unsigned int mask = READ_ONCE(sct_mask);
bool want_gp = hide_uid_on && allow_sct && (mask & RS_SCT_GP);
bool want_sp = hide_uid_on && allow_sct && (mask & RS_SCT_SP);
bool want_io = hide_uid_on && allow_sct && (mask & RS_SCT_IO);
bool want_fa = need_path_sct && allow_sct && (mask & RS_SCT_FA);
bool want_fa2 = need_path_sct && allow_sct && (mask & RS_SCT_FA2);
bool need_kstat = READ_ONCE(spoof_stat) && (g_kstat_count > 0);
	bool need_statfs = READ_ONCE(spoof_stat) && (g_kstat_count > 0 || g_mount_hide_count > 0);
bool need_mounts = READ_ONCE(hide_mounts);
bool need_stx_any = need_kstat || (need_mounts && g_mount_hide_count > 0);
	bool want_stat = (need_path_sct || need_stx_any) && allow_sct && (mask & RS_SCT_STAT);
bool want_open = need_path_sct && allow_sct && (mask & RS_SCT_OPEN);
bool want_sfs = need_path_sct && allow_sct && (mask & RS_SCT_STATFS);
bool want_fsfs = need_statfs && allow_sct && (mask & RS_SCT_STATFS);
bool want_gd64 = (g_dir_count > 0) && allow_sct && (mask & RS_SCT_GETDENTS);
bool want_rl = (need_kstat || need_path_sct) && allow_sct && (mask & RS_SCT_READLINK);
bool want_xattr = need_path_sct && allow_sct && (mask & RS_SCT_XATTR);
bool want_zw_path = zw_on && allow_sct && (mask & RS_SCT_ZW_PATH);
bool want_fdinfo = (need_kstat || (need_mounts && g_mount_hide_count > 0)) && allow_sct;
bool want_statmnt = need_mounts && allow_sct && (mask & RS_SCT_STATMNT);
bool sct_path_ready;
bool need_open;
bool need_lookup;
bool need_getname;
bool need_exec = (g_rule_count > 0) || (g_rm_dir_count > 0) || su_on;
int ret;

if (want_gp || want_sp || want_io)
rs_try_install_sct_prio_hooks();

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
if (!want_gp && sct_gp_active && g_sct_gp_slot && orig_sys_gp) {
		rs_sct_write_slot(g_sct_gp_slot, g_sct_gp_hook, orig_sys_gp);
		sct_gp_active = false;
		g_sct_gp_slot = NULL;
		g_sct_gp_hook = NULL;
		g_prio_fast_gp = false;
	}
if (!want_sp && sct_sp_active && g_sct_sp_slot && orig_sys_sp) {
		rs_sct_write_slot(g_sct_sp_slot, g_sct_sp_hook, orig_sys_sp);
		sct_sp_active = false;
		g_sct_sp_slot = NULL;
		g_sct_sp_hook = NULL;
		g_prio_fast_sp = false;
	}
if (!want_io && sct_io_active && g_sct_io_slot && orig_sys_io) {
		rs_sct_write_slot(g_sct_io_slot, g_sct_io_hook, orig_sys_io);
		sct_io_active = false;
		g_sct_io_slot = NULL;
		g_sct_io_hook = NULL;
		g_prio_fast_io = false;
	}
#endif

if (!sct_gp_active && hide_uid_on && !getprio_registered) {
memset(&rp_getprio, 0, sizeof(rp_getprio));
rp_getprio.kp.symbol_name = "__arm64_sys_getpriority";
rp_getprio.entry_handler = rp_getprio_entry;
rp_getprio.handler = rp_esrch_ret;
rp_getprio.maxactive = 256;
if (register_kretprobe(&rp_getprio) == 0)
getprio_registered = true;
} else if ((sct_gp_active || !hide_uid_on) && getprio_registered) {
unregister_kretprobe(&rp_getprio);
getprio_registered = false;
}

if (!sct_sp_active && hide_uid_on && !setprio_registered) {
memset(&rp_setprio, 0, sizeof(rp_setprio));
rp_setprio.kp.symbol_name = "__arm64_sys_setpriority";
rp_setprio.entry_handler = rp_getprio_entry;
rp_setprio.handler = rp_esrch_ret;
rp_setprio.maxactive = 128;
if (register_kretprobe(&rp_setprio) == 0)
setprio_registered = true;
} else if ((sct_sp_active || !hide_uid_on) && setprio_registered) {
unregister_kretprobe(&rp_setprio);
setprio_registered = false;
}

if (!sct_io_active && hide_uid_on && !ioprio_registered) {
memset(&rp_ioprio, 0, sizeof(rp_ioprio));
rp_ioprio.kp.symbol_name = "__arm64_sys_ioprio_get";
rp_ioprio.entry_handler = rp_ioprio_entry;
rp_ioprio.handler = rp_esrch_ret;
rp_ioprio.maxactive = 128;
if (register_kretprobe(&rp_ioprio) == 0)
ioprio_registered = true;
} else if ((sct_io_active || !hide_uid_on) && ioprio_registered) {
unregister_kretprobe(&rp_ioprio);
ioprio_registered = false;
}

if ((want_fa && !sct_fa_active) || (want_fa2 && !sct_fa2_active))
rs_try_install_sct_fa_hook();
if (want_stat && (!sct_nfa_active || !sct_stx_active || !sct_fstat_active))
rs_try_install_sct_stat_hooks();
if (want_open && (!sct_open_active || !sct_open2_active))
		rs_try_install_sct_open_hook();
if (want_sfs && !sct_sfs_active)
	rs_try_install_sct_statfs_hook();
if (want_fsfs && !sct_fsfs_active)
	rs_try_install_sct_fstatfs_hook();
if (want_gd64 && !sct_gd64_active)
	rs_try_install_sct_gd64_hook();
if (want_rl && !sct_rl_active)
rs_try_install_sct_readlink_hook();
if (want_xattr && (!sct_gx_active || !sct_lgx_active || !sct_lx_active || !sct_llx_active))
rs_try_install_sct_xattr_hooks();
if (want_zw_path && (!sct_mk_active || !sct_ul_active || !sct_rn_active ||
     !sct_rn2_active || !sct_fcm_active || !sct_fcm2_active || !sct_utm_active))
rs_try_install_sct_zw_path_hooks();
if (want_statmnt && (!sct_sm_active || !sct_lm_active))
rs_try_install_sct_statmount_hooks();

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
if (!want_statmnt) {
#ifdef RS_HAVE_STATMOUNT
if (sct_lm_active && g_sct_lm_slot && orig_sys_lm) { rs_sct_write_slot(g_sct_lm_slot, rs_hook_sys_listmount, orig_sys_lm); sct_lm_active = false; g_sct_lm_slot = NULL; }
if (sct_sm_active && g_sct_sm_slot && orig_sys_sm) { rs_sct_write_slot(g_sct_sm_slot, rs_hook_sys_statmount, orig_sys_sm); sct_sm_active = false; g_sct_sm_slot = NULL; }
#endif
}
if (!want_zw_path) {
if (sct_utm_active && g_sct_utm_slot && orig_sys_utm) { rs_sct_write_slot(g_sct_utm_slot, rs_hook_sys_utimensat, orig_sys_utm); sct_utm_active = false; g_sct_utm_slot = NULL; }
if (sct_fcm2_active && g_sct_fcm2_slot && orig_sys_fcm2) { rs_sct_write_slot(g_sct_fcm2_slot, rs_hook_sys_fchmodat2, orig_sys_fcm2); sct_fcm2_active = false; g_sct_fcm2_slot = NULL; }
if (sct_fcm_active && g_sct_fcm_slot && orig_sys_fcm) { rs_sct_write_slot(g_sct_fcm_slot, rs_hook_sys_fchmodat, orig_sys_fcm); sct_fcm_active = false; g_sct_fcm_slot = NULL; }
if (sct_rn2_active && g_sct_rn2_slot && orig_sys_rn2) { rs_sct_write_slot(g_sct_rn2_slot, rs_hook_sys_renameat2, orig_sys_rn2); sct_rn2_active = false; g_sct_rn2_slot = NULL; }
if (sct_rn_active && g_sct_rn_slot && orig_sys_rn) { rs_sct_write_slot(g_sct_rn_slot, rs_hook_sys_renameat, orig_sys_rn); sct_rn_active = false; g_sct_rn_slot = NULL; }
if (sct_ul_active && g_sct_ul_slot && orig_sys_ul) { rs_sct_write_slot(g_sct_ul_slot, rs_hook_sys_unlinkat, orig_sys_ul); sct_ul_active = false; g_sct_ul_slot = NULL; }
if (sct_mk_active && g_sct_mk_slot && orig_sys_mk) { rs_sct_write_slot(g_sct_mk_slot, rs_hook_sys_mkdirat, orig_sys_mk); sct_mk_active = false; g_sct_mk_slot = NULL; }
}
if (!want_xattr) {
if (sct_llx_active && g_sct_llx_slot && orig_sys_llx) { rs_sct_write_slot(g_sct_llx_slot, rs_hook_sys_llistxattr, orig_sys_llx); sct_llx_active = false; g_sct_llx_slot = NULL; }
if (sct_lx_active && g_sct_lx_slot && orig_sys_lx) { rs_sct_write_slot(g_sct_lx_slot, rs_hook_sys_listxattr, orig_sys_lx); sct_lx_active = false; g_sct_lx_slot = NULL; }
if (sct_lgx_active && g_sct_lgx_slot && orig_sys_lgx) { rs_sct_write_slot(g_sct_lgx_slot, rs_hook_sys_lgetxattr, orig_sys_lgx); sct_lgx_active = false; g_sct_lgx_slot = NULL; }
if (sct_gx_active && g_sct_gx_slot && orig_sys_gx) { rs_sct_write_slot(g_sct_gx_slot, rs_hook_sys_getxattr, orig_sys_gx); sct_gx_active = false; g_sct_gx_slot = NULL; }
}
if (!want_rl && sct_rl_active && g_sct_rl_slot && orig_sys_rl) {
		rs_sct_write_slot(g_sct_rl_slot, rs_hook_sys_readlinkat, orig_sys_rl);
		sct_rl_active = false;
		g_sct_rl_slot = NULL;
	}
	if (!want_gd64 && sct_gd64_active && g_sct_gd64_slot && orig_sys_gd64) {
		rs_sct_write_slot(g_sct_gd64_slot, rs_hook_sys_getdents64, orig_sys_gd64);
		sct_gd64_active = false;
		g_sct_gd64_slot = NULL;
	}
	if (!want_fsfs && sct_fsfs_active && g_sct_fsfs_slot && orig_sys_fsfs) {
		rs_sct_write_slot(g_sct_fsfs_slot, rs_hook_sys_fstatfs, orig_sys_fsfs);
		sct_fsfs_active = false;
		g_sct_fsfs_slot = NULL;
	}
	if (!want_sfs && sct_sfs_active && g_sct_sfs_slot && orig_sys_sfs) {
		rs_sct_write_slot(g_sct_sfs_slot, rs_hook_sys_statfs, orig_sys_sfs);
		sct_sfs_active = false;
		g_sct_sfs_slot = NULL;
	}
	if (!want_open && sct_open2_active && g_sct_open2_slot && orig_sys_open2) {
		rs_sct_write_slot(g_sct_open2_slot, rs_hook_sys_openat2, orig_sys_open2);
		sct_open2_active = false;
		g_sct_open2_slot = NULL;
	}
	if (!want_open && sct_open_active && g_sct_open_slot && orig_sys_open) {
		rs_sct_write_slot(g_sct_open_slot, rs_hook_sys_openat, orig_sys_open);
		sct_open_active = false;
		g_sct_open_slot = NULL;
	}
	if (!want_stat && sct_fstat_active && g_sct_fstat_slot && orig_sys_fstat) {
		rs_sct_write_slot(g_sct_fstat_slot, rs_hook_sys_fstat, orig_sys_fstat);
		sct_fstat_active = false;
		g_sct_fstat_slot = NULL;
	}
	if (!want_stat && sct_stx_active && g_sct_stx_slot && orig_sys_stx) {
		rs_sct_write_slot(g_sct_stx_slot, rs_hook_sys_statx, orig_sys_stx);
		sct_stx_active = false;
		g_sct_stx_slot = NULL;
	}
if (!want_stat && sct_nfa_active && g_sct_nfa_slot && orig_sys_nfa) {
rs_sct_write_slot(g_sct_nfa_slot, rs_hook_sys_newfstatat, orig_sys_nfa);
sct_nfa_active = false;
g_sct_nfa_slot = NULL;
}
if (!want_fa2 && sct_fa2_active && g_sct_fa2_slot && orig_sys_fa2) {
rs_sct_write_slot(g_sct_fa2_slot, rs_hook_sys_faccessat2, orig_sys_fa2);
sct_fa2_active = false;
g_sct_fa2_slot = NULL;
}
if (!want_fa && sct_fa_active && g_sct_fa_slot && orig_sys_fa) {
rs_sct_write_slot(g_sct_fa_slot, rs_hook_sys_faccessat, orig_sys_fa);
sct_fa_active = false;
g_sct_fa_slot = NULL;
}
#endif

sct_path_ready = allow_sct && sct_fa_active && sct_fa2_active &&
			 sct_nfa_active && sct_stx_active && sct_open_active &&
			 sct_open2_active && sct_sfs_active;
	WRITE_ONCE(g_vfs_sct_active, allow_sct && vfs_sct_want && sct_path_ready);
	need_open = (has_vfs_open && !READ_ONCE(g_vfs_sct_active)) || ((zw_on || su_on) && !sct_open_active);
	need_lookup = (has_vfs_open && !READ_ONCE(g_vfs_sct_active)) || ((zw_on || su_on) && !sct_path_ready);
need_getname = su_on && !sct_path_ready;

if (need_getname && !getname_registered) {
memset(&rp_getname, 0, sizeof(rp_getname));
rp_getname.kp.symbol_name = "getname_flags";
rp_getname.entry_handler = rp_getname_entry;
rp_getname.handler = rp_getname_ret;
rp_getname.maxactive = 256;
ret = register_kretprobe(&rp_getname);
if (ret < 0)
return ret;
getname_registered = true;
} else if (!need_getname && getname_registered) {
unregister_kretprobe(&rp_getname);
getname_registered = false;
}

if (!sct_fa_active && su_on && !fa_registered) {
memset(&rp_fa, 0, sizeof(rp_fa));
rp_fa.kp.symbol_name = "__arm64_sys_faccessat";
rp_fa.entry_handler = rp_fa_entry;
rp_fa.handler = rp_fa_ret;
rp_fa.data_size = sizeof(struct rs_fa_data);
rp_fa.maxactive = 256;
ret = register_kretprobe(&rp_fa);
if (ret < 0)
return ret;
fa_registered = true;
} else if ((sct_fa_active || !su_on) && fa_registered) {
unregister_kretprobe(&rp_fa);
fa_registered = false;
}

if (!sct_fa2_active && su_on && !fa2_registered) {
memset(&rp_fa2, 0, sizeof(rp_fa2));
rp_fa2.kp.symbol_name = "__arm64_sys_faccessat2";
rp_fa2.entry_handler = rp_fa_entry;
rp_fa2.handler = rp_fa_ret;
rp_fa2.data_size = sizeof(struct rs_fa_data);
rp_fa2.maxactive = 256;
if (register_kretprobe(&rp_fa2) == 0)
fa2_registered = true;
} else if ((sct_fa2_active || !su_on) && fa2_registered) {
unregister_kretprobe(&rp_fa2);
fa2_registered = false;
}

if (need_open && !open_registered) {
memset(&kp_open, 0, sizeof(kp_open));
kp_open.symbol_name = "do_filp_open";
kp_open.pre_handler = kp_open_pre;
ret = register_kprobe(&kp_open);
if (ret < 0)
return ret;
open_registered = true;
} else if (!need_open && open_registered) {
unregister_kprobe(&kp_open);
open_registered = false;
}

if (need_lookup && !lookup_registered) {
memset(&kp_lookup, 0, sizeof(kp_lookup));
kp_lookup.symbol_name = "filename_lookup";
kp_lookup.pre_handler = kp_lookup_pre;
ret = register_kprobe(&kp_lookup);
if (ret < 0)
return ret;
lookup_registered = true;
} else if (!need_lookup && lookup_registered) {
unregister_kprobe(&kp_lookup);
lookup_registered = false;
}

if (need_exec && !exec_registered) {
memset(&kp_exec, 0, sizeof(kp_exec));
kp_exec.symbol_name = "do_execveat_common";
kp_exec.pre_handler = kp_exec_pre;
ret = register_kprobe(&kp_exec);
if (ret == 0)
exec_registered = true;
else
pr_warn("rs_vfs: register_kprobe(do_execveat_common) failed: %d\n", ret);
} else if (!need_exec && exec_registered) {
unregister_kprobe(&kp_exec);
exec_registered = false;
}

if (!sct_nfa_active && need_kstat && !fstatat_registered) {
memset(&rp_fstatat, 0, sizeof(rp_fstatat));
rp_fstatat.kp.symbol_name = "__arm64_sys_newfstatat";
rp_fstatat.entry_handler = rp_fstatat_entry;
rp_fstatat.handler = rp_stat_ret;
rp_fstatat.data_size = sizeof(struct rs_stat_data);
rp_fstatat.maxactive = 256;
if (register_kretprobe(&rp_fstatat) == 0)
fstatat_registered = true;
else
pr_warn("rs_vfs: register_kretprobe(newfstatat) failed\n");
} else if ((sct_nfa_active || !need_kstat) && fstatat_registered) {
unregister_kretprobe(&rp_fstatat);
fstatat_registered = false;
}

if (!sct_fstat_active && need_kstat && !fstat_registered) {
memset(&rp_fstat, 0, sizeof(rp_fstat));
rp_fstat.kp.symbol_name = "__arm64_sys_newfstat";
rp_fstat.entry_handler = rp_fstat_entry;
rp_fstat.handler = rp_stat_ret;
rp_fstat.data_size = sizeof(struct rs_stat_data);
rp_fstat.maxactive = 256;
if (register_kretprobe(&rp_fstat) == 0)
fstat_registered = true;
} else if ((sct_fstat_active || !need_kstat) && fstat_registered) {
unregister_kretprobe(&rp_fstat);
fstat_registered = false;
}

if (!sct_stx_active && need_stx_any && !statx_registered) {
memset(&rp_statx, 0, sizeof(rp_statx));
rp_statx.kp.symbol_name = "__arm64_sys_statx";
rp_statx.entry_handler = rp_statx_entry;
rp_statx.handler = rp_statx_ret;
rp_statx.data_size = sizeof(struct rs_stat_data);
rp_statx.maxactive = 256;
if (register_kretprobe(&rp_statx) == 0)
statx_registered = true;
} else if ((sct_stx_active || !need_stx_any) && statx_registered) {
unregister_kretprobe(&rp_statx);
statx_registered = false;
}

if (!sct_rl_active && need_kstat && !readlink_registered) {
memset(&rp_readlinkat, 0, sizeof(rp_readlinkat));
rp_readlinkat.kp.symbol_name = "__arm64_sys_readlinkat";
rp_readlinkat.entry_handler = rp_readlinkat_entry;
rp_readlinkat.handler = rp_readlinkat_ret;
rp_readlinkat.data_size = sizeof(struct rs_readlink_data);
rp_readlinkat.maxactive = 128;
if (register_kretprobe(&rp_readlinkat) == 0)
readlink_registered = true;
else
pr_warn("rs_vfs: register_kretprobe(readlinkat) failed\n");
} else if ((sct_rl_active || !need_kstat) && readlink_registered) {
unregister_kretprobe(&rp_readlinkat);
readlink_registered = false;
}

if (!sct_fsfs_active && need_statfs && p_vfs_statfs && !vfs_statfs_registered) {
memset(&rp_vfs_statfs, 0, sizeof(rp_vfs_statfs));
rp_vfs_statfs.kp.symbol_name = "vfs_statfs";
rp_vfs_statfs.entry_handler = rp_vfs_statfs_entry;
rp_vfs_statfs.handler = rp_vfs_statfs_ret;
rp_vfs_statfs.data_size = sizeof(struct rs_statfs_data);
rp_vfs_statfs.maxactive = 256;
if (register_kretprobe(&rp_vfs_statfs) == 0)
vfs_statfs_registered = true;
else
pr_warn("rs_vfs: register_kretprobe(vfs_statfs) failed\n");
} else if ((sct_fsfs_active || !need_statfs) && vfs_statfs_registered) {
unregister_kretprobe(&rp_vfs_statfs);
vfs_statfs_registered = false;
}

if (need_mounts && allow_sct && !mnt_ops_active)
		rs_try_install_mnt_ops_hook();
if (need_kstat && allow_sct && (!maps_ops_active || !smaps_ops_active))
rs_try_install_maps_ops_hooks();
if (want_fdinfo && !fdinfo_ops_active)
rs_try_install_fdinfo_ops_hook();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	if ((!need_mounts || !allow_sct) && mnt_ops_active && g_mounts_show_slot && orig_m_show) {
		rs_kptr_write_slot((void **)g_mounts_show_slot, (void *)rs_hook_m_show, (void *)orig_m_show);
		mnt_ops_active = false;
		g_mounts_show_slot = NULL;
	}
	if ((!need_kstat || !allow_sct) && maps_ops_active && g_maps_show_slot && orig_maps_show) {
		rs_kptr_write_slot((void **)g_maps_show_slot, (void *)rs_hook_maps_show, (void *)orig_maps_show);
		maps_ops_active = false;
		g_maps_show_slot = NULL;
	}
if ((!need_kstat || !allow_sct) && smaps_ops_active && g_smaps_show_slot && orig_smaps_show) {
rs_kptr_write_slot((void **)g_smaps_show_slot, (void *)rs_hook_smaps_show, (void *)orig_smaps_show);
smaps_ops_active = false;
g_smaps_show_slot = NULL;
}
if (!want_fdinfo && fdinfo_ops_active) {
if (g_fdinfo_ri_slot && orig_fdinfo_ri) {
rs_kptr_write_slot((void **)g_fdinfo_ri_slot, (void *)rs_hook_fdinfo_read_iter, (void *)orig_fdinfo_ri);
g_fdinfo_ri_slot = NULL;
}
if (g_fdinfo_r_slot && orig_fdinfo_r) {
rs_kptr_write_slot((void **)g_fdinfo_r_slot, (void *)rs_hook_fdinfo_read, (void *)orig_fdinfo_r);
g_fdinfo_r_slot = NULL;
}
fdinfo_ops_active = false;
}
#endif

if (!maps_ops_active && need_kstat && !maps_kp_registered) {
	memset(&rp_show_map, 0, sizeof(rp_show_map));
	rp_show_map.kp.symbol_name = "show_map";
	rp_show_map.entry_handler = rp_maps_seq_entry;
	rp_show_map.handler = rp_maps_seq_ret;
	rp_show_map.data_size = sizeof(struct rs_seq_data);
	rp_show_map.maxactive = 128;
	if (register_kretprobe(&rp_show_map) == 0)
		maps_kp_registered = true;
} else if ((maps_ops_active || !need_kstat) && maps_kp_registered) {
	unregister_kretprobe(&rp_show_map);
	maps_kp_registered = false;
}

if (!smaps_ops_active && need_kstat && !smaps_kp_registered) {
	memset(&rp_show_smap, 0, sizeof(rp_show_smap));
	rp_show_smap.kp.symbol_name = "show_smap";
	rp_show_smap.entry_handler = rp_maps_seq_entry;
	rp_show_smap.handler = rp_maps_seq_ret;
	rp_show_smap.data_size = sizeof(struct rs_seq_data);
	rp_show_smap.maxactive = 128;
	if (register_kretprobe(&rp_show_smap) == 0)
		smaps_kp_registered = true;
} else if ((smaps_ops_active || !need_kstat) && smaps_kp_registered) {
	unregister_kretprobe(&rp_show_smap);
	smaps_kp_registered = false;
}

	if (!mnt_ops_active && need_mounts && !mountinfo_registered) {
memset(&rp_mountinfo, 0, sizeof(rp_mountinfo));
rp_mountinfo.kp.symbol_name = "show_mountinfo";
rp_mountinfo.entry_handler = rp_seq_entry;
rp_mountinfo.handler = rp_seq_ret;
rp_mountinfo.data_size = sizeof(struct rs_seq_data);
rp_mountinfo.maxactive = 128;
if (register_kretprobe(&rp_mountinfo) == 0)
mountinfo_registered = true;
} else if ((mnt_ops_active || !need_mounts) && mountinfo_registered) {
unregister_kretprobe(&rp_mountinfo);
mountinfo_registered = false;
}

if (!mnt_ops_active && need_mounts && !vfsmnt_registered) {
memset(&rp_vfsmnt, 0, sizeof(rp_vfsmnt));
rp_vfsmnt.kp.symbol_name = "show_vfsmnt";
rp_vfsmnt.entry_handler = rp_seq_entry;
rp_vfsmnt.handler = rp_seq_ret;
rp_vfsmnt.data_size = sizeof(struct rs_seq_data);
rp_vfsmnt.maxactive = 128;
if (register_kretprobe(&rp_vfsmnt) == 0)
vfsmnt_registered = true;
} else if ((mnt_ops_active || !need_mounts) && vfsmnt_registered) {
unregister_kretprobe(&rp_vfsmnt);
vfsmnt_registered = false;
}

if (!mnt_ops_active && need_mounts && !vfsstat_registered) {
memset(&rp_vfsstat, 0, sizeof(rp_vfsstat));
rp_vfsstat.kp.symbol_name = "show_vfsstat";
rp_vfsstat.entry_handler = rp_seq_entry;
rp_vfsstat.handler = rp_seq_ret;
rp_vfsstat.data_size = sizeof(struct rs_seq_data);
rp_vfsstat.maxactive = 128;
if (register_kretprobe(&rp_vfsstat) == 0)
vfsstat_registered = true;
} else if ((mnt_ops_active || !need_mounts) && vfsstat_registered) {
unregister_kretprobe(&rp_vfsstat);
vfsstat_registered = false;
}
return 0;
}

static int rs_su_target_set(const char *val, const struct kernel_param *kp)
{
char *buf, *q;
size_t len;
struct rs_su_cfg *old, *next;
int ret = 0;

if (!val)
return -EINVAL;
buf = kstrndup(val, RS_VFS_MAX_PATH - 1, GFP_KERNEL);
if (!buf)
return -ENOMEM;
q = strim(buf);
len = strlen(q);
if (len > 0 && q[0] != '/') {
kfree(buf);
return -EINVAL;
}

mutex_lock(&g_su_cfg_mutex);
old = rcu_dereference_protected(g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));
next = kzalloc(sizeof(*next), GFP_KERNEL);
if (!next) {
mutex_unlock(&g_su_cfg_mutex);
kfree(buf);
return -ENOMEM;
}
if (old) {
next->uid_count = old->uid_count;
memcpy(next->uids, old->uids, old->uid_count * sizeof(u32));
}
if (len > 0) {
memcpy(next->target, q, len + 1);
next->target_len = (u16)len;
}
rcu_assign_pointer(g_su_cfg, next);
synchronize_rcu();
kfree(old);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
kfree(buf);
return ret;
}

static int rs_su_target_get(char *buffer, const struct kernel_param *kp)
{
const struct rs_su_cfg *cfg;
int len;

mutex_lock(&g_su_cfg_mutex);
cfg = rcu_dereference_protected(g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));
len = scnprintf(buffer, PAGE_SIZE, "%s\n", (cfg && cfg->target_len) ? cfg->target : "");
mutex_unlock(&g_su_cfg_mutex);
return len;
}

static int rs_su_uids_set(const char *val, const struct kernel_param *kp)
{
char *buf, *p, *tok;
struct rs_su_cfg *old, *next;
int ret = 0;

if (!val)
return -EINVAL;
buf = kstrndup(val, 4095, GFP_KERNEL);
if (!buf)
return -ENOMEM;

next = kzalloc(sizeof(*next), GFP_KERNEL);
if (!next) {
kfree(buf);
return -ENOMEM;
}

p = strim(buf);
while ((tok = strsep(&p, ", \t\n\r")) != NULL) {
u32 uid = 0;
u16 i;
bool dup = false;

if (!tok[0])
continue;
if (kstrtou32(tok, 10, &uid) != 0 || uid == 0 || uid > 0x7fffffffU)
continue;
for (i = 0; i < next->uid_count; i++) {
if (next->uids[i] == uid) {
dup = true;
break;
}
}
if (!dup && next->uid_count < RS_SU_MAX_UIDS)
next->uids[next->uid_count++] = uid;
}
kfree(buf);

mutex_lock(&g_su_cfg_mutex);
old = rcu_dereference_protected(g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));
if (old && old->target_len > 0) {
memcpy(next->target, old->target, old->target_len + 1);
next->target_len = old->target_len;
}
rcu_assign_pointer(g_su_cfg, next);
synchronize_rcu();
kfree(old);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
return ret;
}

static int rs_su_uids_get(char *buffer, const struct kernel_param *kp)
{
const struct rs_su_cfg *cfg;
int off = 0;
u16 i;

mutex_lock(&g_su_cfg_mutex);
cfg = rcu_dereference_protected(g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));
if (cfg) {
for (i = 0; i < cfg->uid_count && off < PAGE_SIZE - 16; i++)
off += scnprintf(buffer + off, PAGE_SIZE - off, "%s%u", i ? "," : "", cfg->uids[i]);
}
off += scnprintf(buffer + off, PAGE_SIZE - off, "\n");
mutex_unlock(&g_su_cfg_mutex);
return off;
}

static const struct kernel_param_ops rs_su_target_ops = {
.set = rs_su_target_set,
.get = rs_su_target_get,
};
static const struct kernel_param_ops rs_su_uids_ops = {
.set = rs_su_uids_set,
.get = rs_su_uids_get,
};

static int rs_hide_uids_set(const char *val, const struct kernel_param *kp)
{
char *buf, *p, *tok;
struct rs_hide_uid_cfg *old, *next;
int ret = 0;

if (!val)
return -EINVAL;
buf = kstrndup(val, 4095, GFP_KERNEL);
if (!buf)
return -ENOMEM;

next = kzalloc(sizeof(*next), GFP_KERNEL);
if (!next) {
kfree(buf);
return -ENOMEM;
}

p = strim(buf);
while ((tok = strsep(&p, ", \t\n\r")) != NULL) {
u32 uid = 0;
u16 i;
bool dup = false;

if (!tok[0])
continue;
if (kstrtou32(tok, 10, &uid) != 0 || uid == 0 || uid > 0x7fffffffU)
continue;
for (i = 0; i < next->uid_count; i++) {
if (next->uids[i] == uid) {
dup = true;
break;
}
}
if (!dup && next->uid_count < RS_SU_MAX_UIDS)
next->uids[next->uid_count++] = uid;
}
kfree(buf);

mutex_lock(&g_su_cfg_mutex);
old = rcu_dereference_protected(g_hide_uid_cfg, lockdep_is_held(&g_su_cfg_mutex));
rcu_assign_pointer(g_hide_uid_cfg, next);
synchronize_rcu();
kfree(old);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
return ret;
}

static int rs_hide_uids_get(char *buffer, const struct kernel_param *kp)
{
const struct rs_hide_uid_cfg *cfg;
int off = 0;
u16 i;

mutex_lock(&g_su_cfg_mutex);
cfg = rcu_dereference_protected(g_hide_uid_cfg, lockdep_is_held(&g_su_cfg_mutex));
if (cfg) {
for (i = 0; i < cfg->uid_count && off < PAGE_SIZE - 16; i++)
off += scnprintf(buffer + off, PAGE_SIZE - off, "%s%u", i ? "," : "", cfg->uids[i]);
}
off += scnprintf(buffer + off, PAGE_SIZE - off, "\n");
mutex_unlock(&g_su_cfg_mutex);
return off;
}

static const struct kernel_param_ops rs_hide_uids_ops = {
.set = rs_hide_uids_set,
.get = rs_hide_uids_get,
};

module_param_cb(su_target, &rs_su_target_ops, NULL, 0600);
module_param_cb(su_uids, &rs_su_uids_ops, NULL, 0600);

static int rs_parse_bool_arg(const char *val, bool *out)
{
const char *q;

if (!val)
return -EINVAL;
q = skip_spaces(val);
switch (*q) {
case '1':
case 'y':
case 'Y':
case 't':
case 'T':
*out = true;
return 0;
case '0':
case 'n':
case 'N':
case 'f':
case 'F':
*out = false;
return 0;
default:
return -EINVAL;
}
}

static int rs_hide_zw_set(const char *val, const struct kernel_param *kp)
{
bool next;
int ret = 0;

if (rs_parse_bool_arg(val, &next) != 0)
return -EINVAL;

mutex_lock(&g_su_cfg_mutex);
WRITE_ONCE(hide_zw, next);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
return ret;
}

static int rs_hide_zw_get(char *buffer, const struct kernel_param *kp)
{
return scnprintf(buffer, PAGE_SIZE, "%c\n", READ_ONCE(hide_zw) ? 'Y' : 'N');
}

static const struct kernel_param_ops rs_hide_zw_ops = {
.set = rs_hide_zw_set,
.get = rs_hide_zw_get,
};

static int rs_hide_mounts_set(const char *val, const struct kernel_param *kp)
{
bool next;
int ret = 0;

if (rs_parse_bool_arg(val, &next) != 0)
return -EINVAL;

mutex_lock(&g_su_cfg_mutex);
WRITE_ONCE(hide_mounts, next);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
return ret;
}

static int rs_hide_mounts_get(char *buffer, const struct kernel_param *kp)
{
return scnprintf(buffer, PAGE_SIZE, "%c\n", READ_ONCE(hide_mounts) ? 'Y' : 'N');
}

static const struct kernel_param_ops rs_hide_mounts_ops = {
.set = rs_hide_mounts_set,
.get = rs_hide_mounts_get,
};

static int rs_stats_get(char *buffer, const struct kernel_param *kp)
{
unsigned long se_total = (unsigned long)atomic_read(&hit_se);
int cpu;
const char *mode = bl_hook_active ? "bl_fast" :
(se_registered ? (se_hook_is_core ? "kp_core" : "kp_sid") : "off");

for_each_possible_cpu(cpu)
se_total += READ_ONCE(per_cpu(pcpu_hit_se, cpu));

return scnprintf(buffer, PAGE_SIZE,
"mode=%s xattr=%d fa_sct=%d fa2_sct=%d prio_sct=%d pf=%d%d%d rules=%d open_rules=%d rm_dirs=%d dirs=%d dadds=%d se_types=%d swa_rules=%d zw=%d kstat_rules=%d spoof=%d open=%d lookup=%d exec=%d su=%d se=%lu swa=%d huid=%d zw_hits=%d kstat=%d mnt=%d nmissed=%lu hooks=o%d,l%d,e%d,gn%d,fa%d:%d,fa2%d:%d,gp%d:%d,io%d:%d,op%d,op2%d,nfa%d,stx%d,fs%d,st%d:%d:%d,mnt%d:%d:%d,mo%d,bl%d,vs%d,sfs%d,fsfs%d,gd%d,rl%d,fdi%d,xat%d,zwp%d,smnt%d,mp%d:%d,sm%d:%d\n",
mode, xattr_hook_active ? 1 : 0, sct_fa_active ? 1 : 0, sct_fa2_active ? 1 : 0,
(sct_gp_active || sct_io_active) ? 1 : 0, g_prio_fast_gp ? 1 : 0, g_prio_fast_sp ? 1 : 0, g_prio_fast_io ? 1 : 0, g_rule_count, g_open_rule_count,
g_rm_dir_count, g_dir_count, g_dir_add_count, g_hide_count, g_swa_count, READ_ONCE(hide_zw) ? 1 : 0,
g_kstat_count, READ_ONCE(spoof_stat) ? 1 : 0,
atomic_read(&hit_open), atomic_read(&hit_lookup),
atomic_read(&hit_exec), atomic_read(&hit_su), se_total,
atomic_read(&hit_swa), atomic_read(&hit_hide_uid), atomic_read(&hit_zw),
atomic_read(&hit_kstat), atomic_read(&hit_mount),
(swa_registered ? rp_swa.nmissed : 0UL) + (fstatat_registered ? rp_fstatat.nmissed : 0UL) +
(fstat_registered ? rp_fstat.nmissed : 0UL) + (statx_registered ? rp_statx.nmissed : 0UL) +
(readlink_registered ? rp_readlinkat.nmissed : 0UL) + (mountinfo_registered ? rp_mountinfo.nmissed : 0UL),
open_registered ? 1 : 0, lookup_registered ? 1 : 0, exec_registered ? 1 : 0,
getname_registered ? 1 : 0,
sct_fa_active ? 1 : 0, fa_registered ? 1 : 0,
sct_fa2_active ? 1 : 0, fa2_registered ? 1 : 0,
sct_gp_active ? 1 : 0, getprio_registered ? 1 : 0,
sct_io_active ? 1 : 0, ioprio_registered ? 1 : 0,
sct_open_active ? 1 : 0, sct_open2_active ? 1 : 0, sct_nfa_active ? 1 : 0, sct_stx_active ? 1 : 0, sct_fstat_active ? 1 : 0,
		fstatat_registered ? 1 : 0, fstat_registered ? 1 : 0, statx_registered ? 1 : 0,
mountinfo_registered ? 1 : 0, vfsmnt_registered ? 1 : 0, vfsstat_registered ? 1 : 0,
		mnt_ops_active ? 1 : 0, bl_hook_active ? 1 : 0, READ_ONCE(g_vfs_sct_active) ? 1 : 0, sct_sfs_active ? 1 : 0, sct_fsfs_active ? 1 : 0, sct_gd64_active ? 1 : 0, sct_rl_active ? 1 : 0, fdinfo_ops_active ? 1 : 0, (sct_gx_active || sct_lgx_active || sct_lx_active || sct_llx_active) ? 1 : 0, (sct_mk_active || sct_ul_active || sct_rn_active || sct_rn2_active || sct_fcm_active || sct_fcm2_active || sct_utm_active) ? 1 : 0, (sct_sm_active || sct_lm_active) ? 1 : 0, maps_ops_active ? 1 : 0, maps_kp_registered ? 1 : 0, smaps_ops_active ? 1 : 0, smaps_kp_registered ? 1 : 0);
}

static int rs_spoof_stat_set(const char *val, const struct kernel_param *kp)
{
bool next;
int ret = 0;

if (rs_parse_bool_arg(val, &next) != 0)
return -EINVAL;

mutex_lock(&g_su_cfg_mutex);
WRITE_ONCE(spoof_stat, next);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
return ret;
}

static int rs_spoof_stat_get(char *buffer, const struct kernel_param *kp)
{
return scnprintf(buffer, PAGE_SIZE, "%c\n", READ_ONCE(spoof_stat) ? 'Y' : 'N');
}

static const struct kernel_param_ops rs_spoof_stat_ops = {
.set = rs_spoof_stat_set,
.get = rs_spoof_stat_get,
};

static const struct kernel_param_ops rs_stats_ops = {
.get = rs_stats_get,
};

static int rs_root_path_set(const char *val, bool is_rp)
{
char *buf, *q;
size_t len;
struct rs_root_cfg *old, *next;
int ret = 0;

if (!val)
return -EINVAL;
buf = kstrndup(val, RS_VFS_MAX_PATH - 1, GFP_KERNEL);
if (!buf)
return -ENOMEM;
q = strim(buf);
len = strlen(q);
if (len > 0 && q[0] != '/') {
kfree(buf);
return -EINVAL;
}

mutex_lock(&g_su_cfg_mutex);
old = rcu_dereference_protected(g_root_cfg, lockdep_is_held(&g_su_cfg_mutex));
next = kzalloc(sizeof(*next), GFP_KERNEL);
if (!next) {
mutex_unlock(&g_su_cfg_mutex);
kfree(buf);
return -ENOMEM;
}
if (old)
*next = *old;
if (is_rp) {
if (len > 0) {
memcpy(next->rp_path, q, len + 1);
next->rp_len = (u16)len;
} else {
next->rp_path[0] = '\0';
next->rp_len = 0;
}
} else {
if (len > 0) {
memcpy(next->su_path, q, len + 1);
next->su_len = (u16)len;
} else {
next->su_path[0] = '\0';
next->su_len = 0;
}
}
rcu_assign_pointer(g_root_cfg, next);
synchronize_rcu();
kfree(old);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
kfree(buf);
return ret;
}

static int rs_root_su_set(const char *val, const struct kernel_param *kp)
{
return rs_root_path_set(val, false);
}

static int rs_root_rp_set(const char *val, const struct kernel_param *kp)
{
return rs_root_path_set(val, true);
}

static int rs_root_su_get(char *buffer, const struct kernel_param *kp)
{
const struct rs_root_cfg *rcfg;
int len;

mutex_lock(&g_su_cfg_mutex);
rcfg = rcu_dereference_protected(g_root_cfg, lockdep_is_held(&g_su_cfg_mutex));
len = scnprintf(buffer, PAGE_SIZE, "%s\n", (rcfg && rcfg->su_len) ? rcfg->su_path : "");
mutex_unlock(&g_su_cfg_mutex);
return len;
}

static int rs_root_rp_get(char *buffer, const struct kernel_param *kp)
{
const struct rs_root_cfg *rcfg;
int len;

mutex_lock(&g_su_cfg_mutex);
rcfg = rcu_dereference_protected(g_root_cfg, lockdep_is_held(&g_su_cfg_mutex));
len = scnprintf(buffer, PAGE_SIZE, "%s\n", (rcfg && rcfg->rp_len) ? rcfg->rp_path : "");
mutex_unlock(&g_su_cfg_mutex);
return len;
}

static const struct kernel_param_ops rs_root_su_ops = {
.set = rs_root_su_set,
.get = rs_root_su_get,
};
static const struct kernel_param_ops rs_root_rp_ops = {
.set = rs_root_rp_set,
.get = rs_root_rp_get,
};

module_param_cb(hide_uids, &rs_hide_uids_ops, NULL, 0600);
module_param_cb(hide_zw, &rs_hide_zw_ops, NULL, 0600);
module_param_cb(spoof_stat, &rs_spoof_stat_ops, NULL, 0600);
module_param_cb(hide_mounts, &rs_hide_mounts_ops, NULL, 0600);
module_param_cb(root_su, &rs_root_su_ops, NULL, 0600);
module_param_cb(root_rp, &rs_root_rp_ops, NULL, 0600);
static int rs_sct_mask_set(const char *val, const struct kernel_param *kp)
{
char buf[32];
unsigned int next = 0;
int ret = 0;

if (!val)
return -EINVAL;
strscpy(buf, val, sizeof(buf));
if (kstrtouint(strim(buf), 0, &next) != 0)
return -EINVAL;
mutex_lock(&g_su_cfg_mutex);
WRITE_ONCE(sct_mask, next & RS_SCT_ALL);
if (g_module_ready)
ret = rs_sync_su_probes_locked();
mutex_unlock(&g_su_cfg_mutex);
return ret;
}

static int rs_sct_mask_get(char *buffer, const struct kernel_param *kp)
{
return scnprintf(buffer, PAGE_SIZE, "0x%x\n", READ_ONCE(sct_mask));
}

static const struct kernel_param_ops rs_sct_mask_ops = {
.set = rs_sct_mask_set,
.get = rs_sct_mask_get,
};

module_param_cb(sct_mask, &rs_sct_mask_ops, NULL, 0600);
module_param_cb(stats, &rs_stats_ops, NULL, 0400);

static u32 rs_next_pow2_clamped(u32 n, u32 min_p2, u32 max_p2)
{
	u32 p = min_p2;

	while (p < n && p < max_p2)
		p <<= 1;
	return p;
}

static int rs_alloc_vfs_tables(u32 rule_cap, u32 rm_cap, u32 kstat_cap, size_t arena_cap)
{
	if (arena_cap > 0) {
		g_str_arena_cap = arena_cap;
		g_str_arena_used = 0;
		g_str_arena = vzalloc(arena_cap);
		if (!g_str_arena)
			return -ENOMEM;
	}
	if (rule_cap > 0) {
		u32 hsz = rs_next_pow2_clamped(rule_cap, 256, 32768);

		g_rule_cap = rule_cap;
		g_hash_mask = hsz - 1;
		g_pool = vzalloc(sizeof(*g_pool) * rule_cap);
		g_buckets = vzalloc(sizeof(*g_buckets) * hsz);
		if (!g_pool || !g_buckets)
			return -ENOMEM;
	}
	if (rm_cap > 0) {
		u32 rsz = rs_next_pow2_clamped(rm_cap, 64, 4096);

		g_rm_dir_cap = rm_cap;
		g_rm_mask = rsz - 1;
		g_rm_dirs = vzalloc(sizeof(*g_rm_dirs) * rm_cap);
		g_rm_buckets = vzalloc(sizeof(*g_rm_buckets) * rsz);
		if (!g_rm_dirs || !g_rm_buckets)
			return -ENOMEM;
	}
	if (kstat_cap > 0) {
		u32 ksz = rs_next_pow2_clamped(kstat_cap, RS_KSTAT_MIN_BUCKETS, 32768);

		g_kstat_cap = kstat_cap;
		g_kstat_mask = ksz - 1;
		g_kstat_pool = vzalloc(sizeof(*g_kstat_pool) * kstat_cap);
		g_kstat_buckets = vzalloc(sizeof(*g_kstat_buckets) * ksz);
		if (!g_kstat_pool || !g_kstat_buckets)
			return -ENOMEM;
	}
	return 0;
}

static int rs_add_rm_dir(const char *s, bool children_only)
{
	char norm[RS_VFS_MAX_PATH];
	size_t sl, dummy = 0;
	u32 h, b, off = 0;
	struct rs_vfs_rm_dir *d;

	sl = rs_normalize_abs_path(s, norm, sizeof(norm));
	if (sl <= 1 || sl >= RS_VFS_MAX_PATH) {
		g_skipped_count++;
		return 0;
	}
	if (!g_rm_dirs || !g_rm_buckets)
		return -ENOMEM;
	h = rs_fnv1a_bounded(norm, sl, &dummy);
	b = h & g_rm_mask;
	for (d = g_rm_buckets[b]; d; d = d->next) {
		if (d->hash == h && d->len == sl &&
		    memcmp(rs_rm_dir_path(d), norm, sl) == 0) {
			if (!children_only)
				d->children_only = 0;
			return 0;
		}
	}
	if ((u32)g_rm_dir_count >= g_rm_dir_cap || !rs_arena_strdup(norm, sl, &off)) {
		g_skipped_count++;
		return -ENOSPC;
	}
	d = &g_rm_dirs[g_rm_dir_count++];
	d->path_off = off;
	d->len = (u16)sl;
	d->children_only = children_only ? 1 : 0;
	d->hash = h;
	d->next = g_rm_buckets[b];
	g_rm_buckets[b] = d;
	return 1;
}

static void rs_copy_kstatfs(struct rs_kstatfs_spoof *dst, const struct kstatfs *src)
{
dst->f_type = src->f_type;
dst->f_bsize = src->f_bsize;
dst->f_blocks = src->f_blocks;
dst->f_bfree = src->f_bfree;
dst->f_bavail = src->f_bavail;
dst->f_files = src->f_files;
dst->f_ffree = src->f_ffree;
dst->f_fsid = src->f_fsid;
dst->f_namelen = src->f_namelen;
dst->f_frsize = src->f_frsize;
dst->f_flags = src->f_flags;
dst->valid = 1;
}

static bool rs_stat_kern_path(const char *path, unsigned int flags,
      struct kstat *out, struct rs_kstatfs_spoof *kfs_out,
      char *canon_out, size_t canon_sz)
{
struct path kp;
int err = 0;

if (!path || path[0] != '/')
return false;
if (!p_kern_path || !p_path_put || !p_vfs_getattr_nosec) {
if (rs_resolve_fs_syms() < 0 || !p_kern_path || !p_path_put || !p_vfs_getattr_nosec)
return false;
}
if (rs_call_kern_path(path, flags, &kp) != 0)
return false;
if (out)
err = rs_call_vfs_getattr_nosec(&kp, out, STATX_BASIC_STATS | STATX_BTIME,
AT_STATX_SYNC_AS_STAT);
if (err == 0 && kfs_out && kp.dentry && kp.dentry->d_sb &&
    kp.dentry->d_sb->s_magic != OVERLAYFS_SUPER_MAGIC && p_vfs_statfs) {
struct kstatfs kfs;

if (rs_call_vfs_statfs(&kp, &kfs) == 0)
rs_copy_kstatfs(kfs_out, &kfs);
}
if (err == 0 && canon_out && canon_sz > 1 && p_d_path) {
char *rp = rs_call_d_path(&kp, canon_out, (int)canon_sz);

if (!IS_ERR_OR_NULL(rp) && rp[0] == '/') {
size_t rlen = strnlen(rp, canon_sz - 1);

if (rp != canon_out)
memmove(canon_out, rp, rlen + 1);
} else {
canon_out[0] = '\0';
}
}
rs_call_path_put(&kp);
return err == 0;
}

static bool rs_capture_non_ovl_parent(const char *path, struct kstat *out,
      struct rs_kstatfs_spoof *kfs_out)
{
char buf[RS_VFS_MAX_PATH];
size_t len;

if (!path || path[0] != '/')
return false;
if (!p_kern_path || !p_path_put || !p_vfs_getattr_nosec)
return false;
len = strnlen(path, RS_VFS_MAX_PATH);
if (len == 0 || len >= RS_VFS_MAX_PATH)
return false;
memcpy(buf, path, len + 1);
while (len > 1) {
char *slash = strrchr(buf, '/');
struct path kp;
struct inode *in;
int err = 0;

if (!slash)
break;
if (slash == buf) {
buf[1] = '\0';
len = 1;
} else {
*slash = '\0';
len = (size_t)(slash - buf);
}
if (rs_call_kern_path(buf, LOOKUP_FOLLOW, &kp) == 0) {
in = d_backing_inode(kp.dentry);
if (in && in->i_sb && in->i_sb->s_magic != OVERLAYFS_SUPER_MAGIC) {
if (out)
err = rs_call_vfs_getattr_nosec(&kp, out,
STATX_BASIC_STATS | STATX_BTIME,
AT_STATX_SYNC_AS_STAT);
if (err == 0 && kfs_out && p_vfs_statfs) {
struct kstatfs kfs;

if (rs_call_vfs_statfs(&kp, &kfs) == 0)
rs_copy_kstatfs(kfs_out, &kfs);
}
rs_call_path_put(&kp);
if (err == 0)
return true;
} else {
rs_call_path_put(&kp);
}
}
if (len <= 1)
break;
}
return false;
}

static void rs_add_mount_hide(const char *path)
{
char norm[RS_VFS_MAX_PATH];
size_t len;
int i;
struct rs_mount_hide *mh;

len = rs_normalize_abs_path(path, norm, sizeof(norm));
if (len <= 1 || len >= RS_VFS_MAX_PATH)
return;
if (!g_mount_hides) {
g_mount_hides = vzalloc(sizeof(*g_mount_hides) * RS_MOUNT_HIDE_MAX);
if (!g_mount_hides)
return;
}
for (i = 0; i < g_mount_hide_count; i++) {
if (g_mount_hides[i].len == len && memcmp(g_mount_hides[i].path, norm, len) == 0)
return;
}
if (g_mount_hide_count >= RS_MOUNT_HIDE_MAX)
return;

mh = &g_mount_hides[g_mount_hide_count++];
memcpy(mh->path, norm, len + 1);
mh->len = (u16)len;
rs_capture_non_ovl_parent(norm, NULL, &mh->kfs);
}

static void rs_kstat_insert(u64 match_dev, u64 match_ino, const struct kstat *spoof,
    u64 spoof_ino, u32 spoof_uid, u32 spoof_gid,
    const char *orig_src, const struct rs_kstatfs_spoof *kfs)
{
struct rs_kstat_entry *e;
u32 b;

if (match_ino == 0)
return;
if (!g_kstat_pool || !g_kstat_buckets)
return;
b = rs_kstat_hash(match_dev, match_ino);
for (e = g_kstat_buckets[b]; e; e = e->next) {
if (e->match_ino == match_ino && e->match_dev == match_dev)
return;
}
if ((u32)g_kstat_count >= g_kstat_cap)
return;

e = &g_kstat_pool[g_kstat_count++];
e->match_dev = match_dev;
e->match_ino = match_ino;
e->spoof_dev = (u64)spoof->dev;
e->spoof_ino = spoof_ino ? spoof_ino : spoof->ino;
e->spoof_uid = spoof_uid;
e->spoof_gid = spoof_gid;
e->atime = spoof->atime;
e->mtime = spoof->mtime;
e->ctime = spoof->ctime;
e->btime = spoof->btime;
e->blksize = spoof->blksize;
e->has_btime = (spoof->result_mask & STATX_BTIME) ? 1 : 0;
if (orig_src && orig_src[0] == '/') {
size_t sl = strnlen(orig_src, RS_VFS_MAX_PATH - 1);

memcpy(e->orig_src, orig_src, sl);
e->orig_src[sl] = '\0';
e->orig_src_len = (u16)sl;
}
if (kfs && kfs->valid)
e->kfs = *kfs;
e->next = g_kstat_buckets[b];
g_kstat_buckets[b] = e;
}

static void rs_kstat_add_vfs(const char *src, const char *dst,
			     dev_t *dst_dev_out, unsigned long *dst_ino_out)
{
struct kstat dst_st, src_st;
struct rs_kstatfs_spoof kfs;
char canon[RS_VFS_MAX_PATH];

memset(&kfs, 0, sizeof(kfs));
canon[0] = '\0';
if (!rs_stat_kern_path(dst, 0, &dst_st, NULL, NULL, 0))
return;
if (dst_dev_out)
*dst_dev_out = dst_st.dev;
if (dst_ino_out)
*dst_ino_out = dst_st.ino;
if (!rs_stat_kern_path(src, LOOKUP_FOLLOW, &src_st, &kfs, canon, sizeof(canon))) {
if (!rs_capture_non_ovl_parent(src, &src_st, &kfs))
return;
{
size_t sl = 0;
u32 h = rs_fnv1a_bounded(src, RS_VFS_MAX_PATH, &sl);
src_st.ino = src_st.ino ^ (0x100000ULL + (u64)(h & 0xfffffU));
}
} else if (!kfs.valid) {
rs_capture_non_ovl_parent(src, NULL, &kfs);
}
rs_kstat_insert((u64)new_encode_dev(dst_st.dev), dst_st.ino, &src_st, src_st.ino,
(u32)__kuid_val(src_st.uid), (u32)__kgid_val(src_st.gid),
canon[0] ? canon : src, &kfs);
}

static void rs_kstat_add_ovl(const char *ovl_path, bool is_new, const char *meta)
{
struct kstat ovl_st, spoof_st;
struct rs_kstatfs_spoof kfs;
bool have_parent;
u64 spoof_ino = 0;
u32 spoof_uid = 0, spoof_gid = 0;
u64 m_dev = 0, m_ino = 0;
unsigned int m_uid = 0, m_gid = 0;
long long m_at = 0, m_mt = 0, m_ct = 0;

memset(&kfs, 0, sizeof(kfs));
if (!rs_stat_kern_path(ovl_path, 0, &ovl_st, NULL, NULL, 0))
return;
have_parent = rs_capture_non_ovl_parent(ovl_path, &spoof_st, &kfs);
if (!have_parent)
memset(&spoof_st, 0, sizeof(spoof_st));

if (meta && meta[0] &&
    sscanf(meta, "%llu:%llu:%u:%u:%lld:%lld:%lld",
   &m_dev, &m_ino, &m_uid, &m_gid, &m_at, &m_mt, &m_ct) == 7) {
spoof_st.dev = new_decode_dev((u32)m_dev);
spoof_uid = (u32)m_uid;
spoof_gid = (u32)m_gid;
spoof_st.atime.tv_sec = (time64_t)m_at;
spoof_st.atime.tv_nsec = 0;
spoof_st.mtime.tv_sec = (time64_t)m_mt;
spoof_st.mtime.tv_nsec = 0;
spoof_st.ctime.tv_sec = (time64_t)m_ct;
spoof_st.ctime.tv_nsec = 0;
spoof_ino = m_ino;
} else if (have_parent) {
spoof_ino = spoof_st.ino;
spoof_uid = (u32)__kuid_val(spoof_st.uid);
spoof_gid = (u32)__kgid_val(spoof_st.gid);
} else {
return;
}

if (is_new) {
size_t sl = 0;
u32 h = rs_fnv1a_bounded(ovl_path, RS_VFS_MAX_PATH, &sl);
spoof_ino = (spoof_ino ? spoof_ino : 1ULL) ^ (0x100000ULL + (u64)(h & 0xfffffU));
}
rs_kstat_insert((u64)new_encode_dev(ovl_st.dev), ovl_st.ino,
&spoof_st, spoof_ino, spoof_uid, spoof_gid, ovl_path, &kfs);
}

static void rs_lookup_dst_id(const char *path, unsigned long *ino_out, dev_t *dev_out)
{
struct file *df;
struct inode *in;

*ino_out = 0;
*dev_out = 0;
if (!path || path[0] != '/' || rs_resolve_fs_syms() < 0)
return;
df = rs_call_filp_open(path, O_RDONLY, 0);
if (IS_ERR(df))
return;
in = file_inode(df);
if (in && in->i_sb) {
*ino_out = in->i_ino;
*dev_out = in->i_sb->s_dev;
}
rs_call_filp_close(df, NULL);
}

static int rs_add_rule_ex(const char *s, const char *d, u8 flags, const char *link_tgt)
{
	char norm_s[RS_VFS_MAX_PATH];
	char norm_d[RS_VFS_MAX_PATH];
	size_t sl = 0, dl = 0, dummy = 0;
	u32 h, b, soff = 0, doff = 0;
	struct rs_vfs_rule *r;
	bool is_exec_only = (flags & RS_RULE_EXEC_ONLY) != 0;
	bool is_remove = (flags & RS_RULE_REMOVE) != 0;

	sl = rs_normalize_abs_path(s, norm_s, sizeof(norm_s));
	dl = (!is_remove && d) ? rs_normalize_abs_path(d, norm_d, sizeof(norm_d)) : 0;
	if (sl == 0 || sl >= RS_VFS_MAX_PATH || (!is_remove && (dl == 0 || dl >= RS_VFS_MAX_PATH))) {
		g_skipped_count++;
		return 0;
	}
	if (!g_pool || !g_buckets)
		return -ENOMEM;
	h = rs_fnv1a_bounded(norm_s, sl, &dummy);

	b = h & g_hash_mask;
	for (r = g_buckets[b]; r; r = r->next) {
		if (r->hash == h && r->src_len == sl &&
		    memcmp(rs_rule_src(r), norm_s, sl) == 0) {
			bool was_exec_only = (r->flags & RS_RULE_EXEC_ONLY) != 0;

			if (was_exec_only && !is_exec_only)
				g_open_rule_count++;
			else if (!was_exec_only && is_exec_only && g_open_rule_count > 0)
				g_open_rule_count--;
			r->flags = flags;
			if (is_remove) {
				r->dst_off = 0;
				r->dst_len = 0;
				r->dst_ino = 0;
				r->dst_dev = 0;
			} else {
				if (r->dst_len >= dl && r->dst_len > 0) {
					memcpy(g_str_arena + r->dst_off, norm_d, dl + 1);
				} else {
					if (!rs_arena_strdup(norm_d, dl, &doff)) {
						g_skipped_count++;
						return -ENOSPC;
					}
					r->dst_off = doff;
				}
				r->dst_len = (u16)dl;
				r->dst_ino = 0;
				r->dst_dev = 0;
				if (is_exec_only)
					rs_lookup_dst_id(norm_d, &r->dst_ino, &r->dst_dev);
				else
					rs_kstat_add_vfs(norm_s, norm_d, &r->dst_dev, &r->dst_ino);
			}
			return 0;
		}
	}

	if ((u32)g_rule_count >= g_rule_cap || !rs_arena_strdup(norm_s, sl, &soff)) {
		g_skipped_count++;
		return -ENOSPC;
	}
	if (!is_remove && !rs_arena_strdup(norm_d, dl, &doff)) {
		g_skipped_count++;
		return -ENOSPC;
	}

	r = &g_pool[g_rule_count++];
	r->src_off = soff;
	r->src_len = (u16)sl;
	r->dst_off = is_remove ? 0 : doff;
	r->dst_len = is_remove ? 0 : (u16)dl;
	r->link_off = 0;
	r->link_len = 0;
	if (!is_remove && (flags & RS_RULE_SYMLINK) && link_tgt && link_tgt[0]) {
		size_t ll = strnlen(link_tgt, RS_VFS_MAX_PATH - 1);
		u32 loff = 0;

		if (ll > 0 && rs_arena_strdup(link_tgt, ll, &loff)) {
			r->link_off = loff;
			r->link_len = (u16)ll;
		}
	}
	r->dst_ino = 0;
	r->dst_dev = 0;
	if (!is_remove) {
		if (is_exec_only)
			rs_lookup_dst_id(norm_d, &r->dst_ino, &r->dst_dev);
		else
			rs_kstat_add_vfs(norm_s, norm_d, &r->dst_dev, &r->dst_ino);
	}
	r->flags = flags;
	r->hash = h;
	r->next = g_buckets[b];
	g_buckets[b] = r;
	if (!is_exec_only)
		g_open_rule_count++;
	return 1;
}

static int rs_add_hide_type(const char *name)
{
size_t len = 0;
u32 h, b;
struct rs_hide_type *ht;

if (!g_hide_pool || !name || !name[0])
return 0;
h = rs_fnv1a_bounded(name, RS_HIDE_MAX_NAME, &len);
if (len == 0 || len >= RS_HIDE_MAX_NAME)
return 0;

b = h & RS_HIDE_HASH_MASK;
for (ht = g_hide_buckets[b]; ht; ht = ht->next) {
if (ht->hash == h && ht->len == len && memcmp(ht->name, name, len) == 0)
return 0;
}
if (g_hide_count >= RS_HIDE_MAX_TYPES)
return -ENOSPC;

ht = &g_hide_pool[g_hide_count++];
memcpy(ht->name, name, len + 1);
ht->len = (u16)len;
ht->hash = h;
ht->next = g_hide_buckets[b];
g_hide_buckets[b] = ht;
return 1;
}

static void rs_populate_mount_hide_ids(void)
{
	struct file *f;
	char *buf, *p, *line;
	loff_t pos = 0;
	ssize_t n;
	int i, j, pass;

	if (!g_mount_hides || g_mount_hide_count <= 0 || rs_resolve_fs_syms() < 0)
		return;
	f = rs_call_filp_open("/proc/self/mountinfo", O_RDONLY, 0);
	if (IS_ERR(f))
		return;
	buf = vzalloc(256 * 1024 + 1);
	if (!buf) {
		rs_call_filp_close(f, NULL);
		return;
	}
	n = rs_call_kernel_read(f, buf, 256 * 1024, &pos);
	rs_call_filp_close(f, NULL);
	if (n <= 0) {
		vfree(buf);
		return;
	}
	buf[n] = '\0';

	p = buf;
	while ((line = strsep(&p, "\n")) != NULL) {
		char *q = line;
		char *cols[5];
		int ci = 0;
		u32 mid = 0, pid = 0;
		size_t mplen;

		while (ci < 5) {
			while (*q == ' ') q++;
			if (!*q) break;
			cols[ci++] = q;
			while (*q && *q != ' ') q++;
			if (*q) *q++ = '\0';
		}
		if (ci < 5)
			continue;
		if (kstrtou32(cols[0], 10, &mid) != 0 || kstrtou32(cols[1], 10, &pid) != 0)
			continue;
		mplen = strlen(cols[4]);
		for (i = 0; i < g_mount_hide_count; i++) {
			struct rs_mount_hide *mh = &g_mount_hides[i];

			if (mh->len == mplen && memcmp(mh->path, cols[4], mplen) == 0) {
				mh->hide_mnt_id = mid;
				mh->spoof_mnt_id = pid;
				break;
			}
		}
	}
	vfree(buf);

	/* 若父挂载本身也被隐藏，沿父链追溯到首个可见祖先 mnt_id */
	for (pass = 0; pass < g_mount_hide_count; pass++) {
		bool changed = false;

		for (i = 0; i < g_mount_hide_count; i++) {
			struct rs_mount_hide *mh = &g_mount_hides[i];

			if (!mh->spoof_mnt_id)
				continue;
			for (j = 0; j < g_mount_hide_count; j++) {
				if (i != j && g_mount_hides[j].hide_mnt_id &&
				    mh->spoof_mnt_id == g_mount_hides[j].hide_mnt_id &&
				    g_mount_hides[j].spoof_mnt_id &&
				    g_mount_hides[j].spoof_mnt_id != mh->spoof_mnt_id) {
					mh->spoof_mnt_id = g_mount_hides[j].spoof_mnt_id;
					changed = true;
					break;
				}
			}
		}
if (!changed)
break;
}
#ifdef RS_HAVE_STATMOUNT
for (i = 0; i < g_mount_hide_count; i++) {
struct rs_mount_hide *mh = &g_mount_hides[i];
struct path kp;

if (p_kern_path && p_path_put && p_vfs_getattr_nosec &&
    rs_call_kern_path(mh->path, LOOKUP_FOLLOW, &kp) == 0) {
struct kstat ks;

memset(&ks, 0, sizeof(ks));
if (rs_call_vfs_getattr_nosec(&kp, &ks, STATX_MNT_ID_UNIQUE, 0) == 0 &&
    (ks.result_mask & STATX_MNT_ID_UNIQUE)) {
mh->hide_mnt_id64 = ks.mnt_id;
}
rs_call_path_put(&kp);
}
if (mh->hide_mnt_id64) {
u64 vis64 = 0;

if (rs_resolve_live_visible_mnt_id(mh->path, STATX_MNT_ID_UNIQUE, &vis64))
mh->spoof_mnt_id64 = vis64;
}
}
#endif
}

static void rs_count_rules_buf(const char *buf, size_t len,
				 u32 *rule_cap_out, u32 *rm_cap_out,
				 u32 *ovl_cap_out)
{
	size_t i = 0;
	u32 rules = 0, rms = 0, ovls = 0;

	while (i < len) {
		size_t lstart = i, lend;

		while (i < len && buf[i] != '\n')
			i++;
		lend = i;
		if (i < len && buf[i] == '\n')
			i++;
		while (lstart < lend && (buf[lstart] == ' ' || buf[lstart] == '\t' ||
					 buf[lstart] == '\r'))
			lstart++;
		if (lstart >= lend || buf[lstart] == '#')
			continue;
		if (memchr(buf + lstart, '\t', lend - lstart) == NULL)
			continue;
		if (strnstr(buf + lstart, "\tremove_dir", lend - lstart) ||
		    strnstr(buf + lstart, "\treplace_dir", lend - lstart))
			rms++;
		else if (strnstr(buf + lstart, "\tovl_", lend - lstart))
			ovls++;
		else if (!strnstr(buf + lstart, "\tmount_hide", lend - lstart))
			rules++;
	}
	*rule_cap_out = rules;
	*rm_cap_out = rms;
	*ovl_cap_out = ovls;
}

static void rs_build_dir_mods(void);

static int rs_load_rules_file(const char *path)
{
	struct file *f;
	char *buf, *p, *line;
	loff_t pos = 0;
	ssize_t n;
	u32 rc = 0, rmc = 0, oc = 0;
	int ret;

	if (rs_resolve_fs_syms() < 0)
		return -ENOENT;

	f = rs_call_filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);
	buf = vzalloc(RS_VFS_MAX_FILE + 1);
	if (!buf) {
		rs_call_filp_close(f, NULL);
		return -ENOMEM;
	}
	n = rs_call_kernel_read(f, buf, RS_VFS_MAX_FILE, &pos);
	rs_call_filp_close(f, NULL);
	if (n <= 0) {
		vfree(buf);
		return 0;
	}
	buf[n] = '\0';

	rs_count_rules_buf(buf, (size_t)n, &rc, &rmc, &oc);
	ret = rs_alloc_vfs_tables(rc, rmc, rc + oc,
				  (rc + rmc > 0) ? ((size_t)n + (size_t)(rc + rmc) * 4 + 1024) : 0);
	if (ret < 0) {
		vfree(buf);
		return ret;
	}

	p = buf;
	while ((line = strsep(&p, "\n")) != NULL) {
		char *q = strim(line);
		char *tab, *tab2, *tab3 = NULL;
		u8 flags = 0;

		if (!q[0] || q[0] == '#')
			continue;
		tab = strchr(q, '\t');
		if (!tab) {
			g_skipped_count++;
			continue;
		}
		*tab++ = '\0';
		tab2 = strchr(tab, '\t');
		if (tab2) {
			const char *kind;

			*tab2++ = '\0';
			tab3 = strchr(tab2, '\t');
			if (tab3)
				*tab3++ = '\0';
			kind = strim(tab2);
			if (strcmp(kind, "exec") == 0)
				flags = RS_RULE_EXEC_ONLY;
			else if (strcmp(kind, "remove") == 0)
				flags = RS_RULE_REMOVE;
			else if (strcmp(kind, "new") == 0)
				flags = RS_RULE_NEW_FILE;
			else if (strcmp(kind, "new_dir") == 0)
				flags = RS_RULE_NEW_DIR;
else if (strcmp(kind, "symlink") == 0)
flags = RS_RULE_SYMLINK;
else if (strcmp(kind, "new_symlink") == 0)
flags = RS_RULE_SYMLINK | RS_RULE_NEW_FILE;
			else if (strcmp(kind, "remove_dir") == 0) {
				if (rs_add_rm_dir(strim(q), false) < 0)
					break;
				continue;
			} else if (strcmp(kind, "replace_dir") == 0) {
				if (rs_add_rm_dir(strim(q), true) < 0)
					break;
				continue;
			} else if (strcmp(kind, "ovl_rep") == 0) {
				rs_kstat_add_ovl(strim(q), false, tab3 ? strim(tab3) : NULL);
				continue;
			} else if (strcmp(kind, "ovl_new") == 0) {
				rs_kstat_add_ovl(strim(q), true, tab3 ? strim(tab3) : NULL);
				continue;
			} else if (strcmp(kind, "mount_hide") == 0) {
				rs_add_mount_hide(strim(q));
				continue;
			}
		}
		if (rs_add_rule_ex(strim(q), strim(tab), flags,
				   (flags & RS_RULE_SYMLINK) && tab3 ? strim(tab3) : NULL) < 0)
			break;
	}
	vfree(buf);
	rs_build_dir_mods();
	if (g_mount_hide_count > 0)
		rs_populate_mount_hide_ids();
	return 0;
}


static int rs_add_rule(const char *s, const char *d, u8 flags)
{
	return rs_add_rule_ex(s, d, flags, NULL);
}

static bool rs_dir_arena_strdup(const char *str, size_t len, u32 *off_out)
{
	size_t need = len + 1;

	if (!g_dir_arena || need > g_dir_arena_cap ||
	    g_dir_arena_used > g_dir_arena_cap - need)
		return false;
	memcpy(g_dir_arena + g_dir_arena_used, str, need);
	*off_out = (u32)g_dir_arena_used;
	g_dir_arena_used += need;
	return true;
}

static bool rs_split_parent_base(const char *path, size_t len,
				 char *parent_out, size_t psz,
				 const char **base_out, size_t *blen_out)
{
	const char *slash;
	size_t plen;

	if (!path || len <= 1 || path[0] != '/')
		return false;
	slash = strrchr(path, '/');
	if (!slash || slash[1] == '\0')
		return false;
	plen = (slash == path) ? 1 : (size_t)(slash - path);
	if (plen >= psz)
		return false;
	memcpy(parent_out, path, plen);
	parent_out[plen] = '\0';
	*base_out = slash + 1;
	*blen_out = len - (size_t)(slash + 1 - path);
	return *blen_out > 0;
}

static bool rs_resolve_dir_identity(const char *dir_path,
				    dev_t *dev_out, u64 *ino_out,
				    u64 *spoof_ino_out, bool *is_new_dir_out)
{
	struct kstat st;
	bool is_rm = false;
	size_t dlen;
	const struct rs_vfs_rule *r;

	*is_new_dir_out = false;
	if (rs_stat_kern_path(dir_path, LOOKUP_FOLLOW, &st, NULL, NULL, 0)) {
		*dev_out = st.dev;
		*ino_out = (u64)st.ino;
		*spoof_ino_out = (u64)st.ino;
		return true;
	}
	dlen = strnlen(dir_path, RS_VFS_MAX_PATH);
	r = rs_vfs_lookup_rule_norm(dir_path, dlen, &is_rm);
	if (!r || !(r->flags & RS_RULE_NEW_DIR))
		return false;
	if (!rs_stat_kern_path(rs_rule_dst(r), 0, &st, NULL, NULL, 0))
		return false;
	*dev_out = st.dev;
	*ino_out = (u64)st.ino;
	*is_new_dir_out = true;
	{
		const struct rs_kstat_entry *ks =
			rs_kstat_lookup((u64)new_encode_dev(st.dev), (u64)st.ino);
		*spoof_ino_out = (ks && ks->spoof_ino) ? ks->spoof_ino : (u64)st.ino;
	}
	return true;
}

static struct rs_dir_mod *rs_get_or_add_dir_mod(const char *dir_path,
						bool wipe_stock)
{
	dev_t ddev = 0;
	u64 dino = 0, s_ino = 0, enc_dev;
	bool is_new = false;
	u64 v;
	u32 b, doff = 0;
	size_t dlen;
	struct rs_dir_mod *dm;

	if (!g_dir_pool || !g_dir_buckets)
		return NULL;
	if (!rs_resolve_dir_identity(dir_path, &ddev, &dino, &s_ino, &is_new))
		return NULL;
	enc_dev = (u64)new_encode_dev(ddev);
	v = dino ^ (enc_dev * 0x9e3779b97f4a7c15ULL);
	v ^= v >> 32;
	v *= 0xff51afd7ed558ccdULL;
	b = (u32)((v ^ (v >> 32)) & g_dir_mask);
	for (dm = g_dir_buckets[b]; dm; dm = dm->next) {
		if (dm->dir_ino == dino && dm->dir_dev == enc_dev) {
			if (wipe_stock)
				dm->wipe_stock = 1;
			return dm;
		}
	}
	if ((u32)g_dir_count >= g_dir_cap)
		return NULL;
	dlen = strnlen(dir_path, RS_VFS_MAX_PATH - 1);
	if (!rs_dir_arena_strdup(dir_path, dlen, &doff))
		return NULL;
	dm = &g_dir_pool[g_dir_count++];
	dm->dir_dev = enc_dev;
	dm->dir_ino = dino;
	dm->self_spoof_ino = s_ino;
	dm->parent_spoof_ino = 0;
	dm->dir_off = doff;
	dm->dir_len = (u16)dlen;
	dm->wipe_stock = wipe_stock ? 1 : 0;
	dm->is_staged_new_dir = is_new ? 1 : 0;
	dm->add_count = 0;
	dm->adds = NULL;
	if (is_new) {
		char pbuf[RS_VFS_MAX_PATH];
		const char *dummy_b = NULL;
		size_t dummy_bl = 0;

		if (rs_split_parent_base(dir_path, dlen, pbuf, sizeof(pbuf),
					 &dummy_b, &dummy_bl)) {
			dev_t pdev = 0;
			u64 pino = 0, psp = 0;
			bool pnew = false;

			if (rs_resolve_dir_identity(pbuf, &pdev, &pino, &psp, &pnew))
				dm->parent_spoof_ino = psp;
		}
	}
	dm->next = g_dir_buckets[b];
	g_dir_buckets[b] = dm;
	return dm;
}

static void rs_dir_mod_add_child(struct rs_dir_mod *dm, const char *name,
				 size_t nlen, u8 d_type, u64 d_ino)
{
	struct rs_dir_add *a;
	u32 noff = 0;

	if (!dm || !g_dir_add_pool || nlen == 0 || nlen >= RS_VFS_MAX_PATH)
		return;
	for (a = dm->adds; a; a = a->next) {
		if (a->name_len == nlen &&
		    memcmp(g_dir_arena + a->name_off, name, nlen) == 0)
			return;
	}
	if ((u32)g_dir_add_count >= g_dir_add_cap ||
	    !rs_dir_arena_strdup(name, nlen, &noff))
		return;
	a = &g_dir_add_pool[g_dir_add_count++];
	a->name_off = noff;
	a->name_len = (u16)nlen;
	a->d_type = d_type;
	a->d_ino = d_ino;
	a->next = dm->adds;
	dm->adds = a;
	dm->add_count++;
}

static u64 rs_rule_spoof_ino(const struct rs_vfs_rule *r)
{
	size_t dummy = 0;

	if (r->dst_ino && g_kstat_count > 0) {
		const struct rs_kstat_entry *ks =
			rs_kstat_lookup((u64)new_encode_dev(r->dst_dev), (u64)r->dst_ino);
		if (ks && ks->spoof_ino)
			return ks->spoof_ino;
	}
	return 0x100000ULL + (u64)(rs_fnv1a_bounded(rs_rule_src(r), r->src_len, &dummy) & 0xfffffU);
}

static u8 rs_rule_dtype(const struct rs_vfs_rule *r)
{
	if (r->flags & RS_RULE_NEW_DIR)
		return DT_DIR;
	if (r->flags & RS_RULE_SYMLINK)
		return DT_LNK;
	return DT_REG;
}

static void rs_build_dir_mods(void)
{
	char parent[RS_VFS_MAX_PATH];
	u32 dcap, acap, hsz;
	size_t acap_bytes;
	int i;
	bool has_wipe = false;

	if (g_rule_count <= 0 && g_rm_dir_count <= 0)
		return;

	dcap = max_t(u32, (u32)(g_rule_count + g_rm_dir_count), 16U);
	acap = max_t(u32, (u32)g_rule_count, 16U);
	hsz = rs_next_pow2_clamped(dcap, 64, 4096);
	acap_bytes = (size_t)dcap * 128 + (size_t)acap * 48 + 1024;

	g_dir_cap = dcap;
	g_dir_mask = hsz - 1;
	g_dir_add_cap = acap;
	g_dir_arena_cap = acap_bytes;
	g_dir_arena_used = 0;
	g_dir_pool = vzalloc(sizeof(*g_dir_pool) * dcap);
	g_dir_buckets = vzalloc(sizeof(*g_dir_buckets) * hsz);
	g_dir_add_pool = vzalloc(sizeof(*g_dir_add_pool) * acap);
	g_dir_arena = vzalloc(acap_bytes);
	if (!g_dir_pool || !g_dir_buckets || !g_dir_add_pool || !g_dir_arena)
		return;

	for (i = 0; i < g_rule_count; i++) {
		const struct rs_vfs_rule *r = &g_pool[i];

		if (r->flags & RS_RULE_NEW_DIR)
			(void)rs_get_or_add_dir_mod(rs_rule_src(r), false);
	}

	for (i = 0; i < g_rm_dir_count; i++) {
		const struct rs_vfs_rm_dir *d = &g_rm_dirs[i];
		const char *dp = rs_rm_dir_path(d);

		if (d->children_only) {
			if (rs_get_or_add_dir_mod(dp, true))
				has_wipe = true;
		} else {
			const char *base = NULL;
			size_t blen = 0;

			if (rs_split_parent_base(dp, d->len, parent, sizeof(parent), &base, &blen))
				(void)rs_get_or_add_dir_mod(parent, false);
		}
	}

	for (i = 0; i < g_rule_count; i++) {
		const struct rs_vfs_rule *r = &g_pool[i];
		const char *base = NULL;
		size_t blen = 0;
		struct rs_dir_mod *dm;

		if (r->flags & RS_RULE_EXEC_ONLY)
			continue;
		if (!(r->flags & (RS_RULE_REMOVE | RS_RULE_NEW_FILE | RS_RULE_NEW_DIR)))
			continue;
		if (!rs_split_parent_base(rs_rule_src(r), r->src_len, parent, sizeof(parent),
					  &base, &blen))
			continue;
		dm = rs_get_or_add_dir_mod(parent, false);
		if (dm && !dm->is_staged_new_dir &&
		    (r->flags & (RS_RULE_NEW_FILE | RS_RULE_NEW_DIR)))
			rs_dir_mod_add_child(dm, base, blen, rs_rule_dtype(r),
					     rs_rule_spoof_ino(r));
	}

	if (has_wipe) {
		for (i = 0; i < g_rule_count; i++) {
			const struct rs_vfs_rule *r = &g_pool[i];
			const char *base = NULL;
			size_t blen = 0;
			struct rs_dir_mod *dm;

			if (r->flags & (RS_RULE_EXEC_ONLY | RS_RULE_REMOVE |
					RS_RULE_NEW_FILE | RS_RULE_NEW_DIR))
				continue;
			if (!rs_split_parent_base(rs_rule_src(r), r->src_len,
						  parent, sizeof(parent), &base, &blen))
				continue;
			dm = rs_get_or_add_dir_mod(parent, false);
			if (dm && dm->wipe_stock && !dm->is_staged_new_dir)
				rs_dir_mod_add_child(dm, base, blen, rs_rule_dtype(r),
						     rs_rule_spoof_ino(r));
		}
	}

	if (g_dir_count <= 0) {
		vfree(g_dir_pool); g_dir_pool = NULL;
		vfree(g_dir_buckets); g_dir_buckets = NULL;
		vfree(g_dir_add_pool); g_dir_add_pool = NULL;
		vfree(g_dir_arena); g_dir_arena = NULL;
	} else if (g_dir_add_count <= 0) {
		vfree(g_dir_add_pool); g_dir_add_pool = NULL;
	}
}

static void rs_load_hide_file(const char *path)
{
struct file *f;
char *buf, *p, *line;
loff_t pos = 0;
ssize_t n;

if (!path || !path[0] || rs_resolve_fs_syms() < 0)
return;

f = rs_call_filp_open(path, O_RDONLY, 0);
if (IS_ERR(f))
return;
buf = vzalloc(RS_HIDE_MAX_FILE + 1);
if (!buf) {
rs_call_filp_close(f, NULL);
return;
}
n = rs_call_kernel_read(f, buf, RS_HIDE_MAX_FILE, &pos);
rs_call_filp_close(f, NULL);
if (n <= 0) {
vfree(buf);
return;
}
buf[n] = '\0';

p = buf;
while ((line = strsep(&p, "\n")) != NULL) {
char *q = strim(line);
char *tname, *end;

if (!q[0] || q[0] == '#')
continue;
if (strncmp(q, "type", 4) != 0 || (q[4] != ' ' && q[4] != '\t'))
continue;
tname = skip_spaces(q + 4);
if (!tname[0])
continue;
end = tname;
while (end[0] && end[0] != ' ' && end[0] != '\t')
end++;
if (end[0])
*end = '\0';
if (rs_add_hide_type(tname) < 0)
break;
}
vfree(buf);
}

static void rs_vfs_cleanup_all(void)
{
struct rs_su_cfg *old_su;
struct rs_hide_uid_cfg *old_hu;
struct rs_root_cfg *old_rt;

mutex_lock(&g_su_cfg_mutex);
g_module_ready = false;
	WRITE_ONCE(g_vfs_sct_active, false);
old_su = rcu_dereference_protected(g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));
old_hu = rcu_dereference_protected(g_hide_uid_cfg, lockdep_is_held(&g_su_cfg_mutex));
old_rt = rcu_dereference_protected(g_root_cfg, lockdep_is_held(&g_su_cfg_mutex));
rcu_assign_pointer(g_su_cfg, NULL);
rcu_assign_pointer(g_hide_uid_cfg, NULL);
rcu_assign_pointer(g_root_cfg, NULL);
mutex_unlock(&g_su_cfg_mutex);
if (old_su || old_hu || old_rt) {
synchronize_rcu();
kfree(old_su);
kfree(old_hu);
kfree(old_rt);
}

if (bl_hook_active || spa_hook_active || xattr_hook_active || sct_fa_active || sct_fa2_active || sct_gp_active || sct_sp_active || sct_io_active || sct_nfa_active || sct_stx_active || sct_fstat_active || sct_open_active || sct_open2_active || sct_sfs_active || sct_fsfs_active || sct_gd64_active || sct_rl_active || sct_gx_active || sct_lgx_active || sct_lx_active || sct_llx_active || sct_mk_active || sct_ul_active || sct_rn_active || sct_rn2_active || sct_fcm_active || sct_fcm2_active || sct_utm_active || sct_sm_active || sct_lm_active || fdinfo_ops_active || mnt_ops_active || maps_ops_active || smaps_ops_active) {
struct rs_bl_patch_arg arg = {
.addr1 = bl_hook_active ? g_blr_addr : NULL,
.insn1 = g_orig_blr_insn,
.orig1 = g_orig_blr_insn,
.addr2 = spa_hook_active ? g_spa_blr_addr : NULL,
.insn2 = g_orig_spa_blr_insn,
.orig2 = g_orig_spa_blr_insn,
.addr3 = xattr_hook_active ? g_xattr_blr_addr : NULL,
.insn3 = g_orig_xattr_blr_insn,
.orig3 = g_orig_xattr_blr_insn,
.err = 0,
};
int retry = 0;

if (arg.addr1 || arg.addr2 || arg.addr3)
stop_machine(rs_apply_bl_stop, &arg, NULL);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
if (smaps_ops_active && g_smaps_show_slot && orig_smaps_show) {
rs_kptr_write_slot((void **)g_smaps_show_slot, (void *)rs_hook_smaps_show, (void *)orig_smaps_show);
smaps_ops_active = false;
g_smaps_show_slot = NULL;
}
if (fdinfo_ops_active) {
if (g_fdinfo_ri_slot && orig_fdinfo_ri) {
rs_kptr_write_slot((void **)g_fdinfo_ri_slot, (void *)rs_hook_fdinfo_read_iter, (void *)orig_fdinfo_ri);
g_fdinfo_ri_slot = NULL;
}
if (g_fdinfo_r_slot && orig_fdinfo_r) {
rs_kptr_write_slot((void **)g_fdinfo_r_slot, (void *)rs_hook_fdinfo_read, (void *)orig_fdinfo_r);
g_fdinfo_r_slot = NULL;
}
fdinfo_ops_active = false;
}
#ifdef RS_HAVE_STATMOUNT
if (sct_lm_active && g_sct_lm_slot && orig_sys_lm) { rs_sct_write_slot(g_sct_lm_slot, rs_hook_sys_listmount, orig_sys_lm); sct_lm_active = false; g_sct_lm_slot = NULL; }
if (sct_sm_active && g_sct_sm_slot && orig_sys_sm) { rs_sct_write_slot(g_sct_sm_slot, rs_hook_sys_statmount, orig_sys_sm); sct_sm_active = false; g_sct_sm_slot = NULL; }
#endif
if (sct_utm_active && g_sct_utm_slot && orig_sys_utm) { rs_sct_write_slot(g_sct_utm_slot, rs_hook_sys_utimensat, orig_sys_utm); sct_utm_active = false; g_sct_utm_slot = NULL; }
if (sct_fcm2_active && g_sct_fcm2_slot && orig_sys_fcm2) { rs_sct_write_slot(g_sct_fcm2_slot, rs_hook_sys_fchmodat2, orig_sys_fcm2); sct_fcm2_active = false; g_sct_fcm2_slot = NULL; }
if (sct_fcm_active && g_sct_fcm_slot && orig_sys_fcm) { rs_sct_write_slot(g_sct_fcm_slot, rs_hook_sys_fchmodat, orig_sys_fcm); sct_fcm_active = false; g_sct_fcm_slot = NULL; }
if (sct_rn2_active && g_sct_rn2_slot && orig_sys_rn2) { rs_sct_write_slot(g_sct_rn2_slot, rs_hook_sys_renameat2, orig_sys_rn2); sct_rn2_active = false; g_sct_rn2_slot = NULL; }
if (sct_rn_active && g_sct_rn_slot && orig_sys_rn) { rs_sct_write_slot(g_sct_rn_slot, rs_hook_sys_renameat, orig_sys_rn); sct_rn_active = false; g_sct_rn_slot = NULL; }
if (sct_ul_active && g_sct_ul_slot && orig_sys_ul) { rs_sct_write_slot(g_sct_ul_slot, rs_hook_sys_unlinkat, orig_sys_ul); sct_ul_active = false; g_sct_ul_slot = NULL; }
if (sct_mk_active && g_sct_mk_slot && orig_sys_mk) { rs_sct_write_slot(g_sct_mk_slot, rs_hook_sys_mkdirat, orig_sys_mk); sct_mk_active = false; g_sct_mk_slot = NULL; }
if (sct_llx_active && g_sct_llx_slot && orig_sys_llx) { rs_sct_write_slot(g_sct_llx_slot, rs_hook_sys_llistxattr, orig_sys_llx); sct_llx_active = false; g_sct_llx_slot = NULL; }
if (sct_lx_active && g_sct_lx_slot && orig_sys_lx) { rs_sct_write_slot(g_sct_lx_slot, rs_hook_sys_listxattr, orig_sys_lx); sct_lx_active = false; g_sct_lx_slot = NULL; }
if (sct_lgx_active && g_sct_lgx_slot && orig_sys_lgx) { rs_sct_write_slot(g_sct_lgx_slot, rs_hook_sys_lgetxattr, orig_sys_lgx); sct_lgx_active = false; g_sct_lgx_slot = NULL; }
if (sct_gx_active && g_sct_gx_slot && orig_sys_gx) { rs_sct_write_slot(g_sct_gx_slot, rs_hook_sys_getxattr, orig_sys_gx); sct_gx_active = false; g_sct_gx_slot = NULL; }
		if (maps_ops_active && g_maps_show_slot && orig_maps_show) {
			rs_kptr_write_slot((void **)g_maps_show_slot, (void *)rs_hook_maps_show, (void *)orig_maps_show);
			maps_ops_active = false;
			g_maps_show_slot = NULL;
		}
		if (mnt_ops_active && g_mounts_show_slot && orig_m_show) {
			rs_kptr_write_slot((void **)g_mounts_show_slot, (void *)rs_hook_m_show, (void *)orig_m_show);
			mnt_ops_active = false;
			g_mounts_show_slot = NULL;
		}
		if (sct_rl_active && g_sct_rl_slot && orig_sys_rl) {
			rs_sct_write_slot(g_sct_rl_slot, rs_hook_sys_readlinkat, orig_sys_rl);
			sct_rl_active = false;
			g_sct_rl_slot = NULL;
		}
		if (sct_gd64_active && g_sct_gd64_slot && orig_sys_gd64) {
			rs_sct_write_slot(g_sct_gd64_slot, rs_hook_sys_getdents64, orig_sys_gd64);
			sct_gd64_active = false;
			g_sct_gd64_slot = NULL;
		}
		if (sct_fsfs_active && g_sct_fsfs_slot && orig_sys_fsfs) {
			rs_sct_write_slot(g_sct_fsfs_slot, rs_hook_sys_fstatfs, orig_sys_fsfs);
			sct_fsfs_active = false;
			g_sct_fsfs_slot = NULL;
		}
		if (sct_sfs_active && g_sct_sfs_slot && orig_sys_sfs) {
			rs_sct_write_slot(g_sct_sfs_slot, rs_hook_sys_statfs, orig_sys_sfs);
			sct_sfs_active = false;
			g_sct_sfs_slot = NULL;
		}
		if (sct_open2_active && g_sct_open2_slot && orig_sys_open2) {
			rs_sct_write_slot(g_sct_open2_slot, rs_hook_sys_openat2, orig_sys_open2);
			sct_open2_active = false;
			g_sct_open2_slot = NULL;
		}
		if (sct_open_active && g_sct_open_slot && orig_sys_open) {
			rs_sct_write_slot(g_sct_open_slot, rs_hook_sys_openat, orig_sys_open);
			sct_open_active = false;
			g_sct_open_slot = NULL;
		}
		if (sct_fstat_active && g_sct_fstat_slot && orig_sys_fstat) {
			rs_sct_write_slot(g_sct_fstat_slot, rs_hook_sys_fstat, orig_sys_fstat);
			sct_fstat_active = false;
			g_sct_fstat_slot = NULL;
		}
		if (sct_stx_active && g_sct_stx_slot && orig_sys_stx) {
			rs_sct_write_slot(g_sct_stx_slot, rs_hook_sys_statx, orig_sys_stx);
			sct_stx_active = false;
			g_sct_stx_slot = NULL;
		}
		if (sct_nfa_active && g_sct_nfa_slot && orig_sys_nfa) {
			rs_sct_write_slot(g_sct_nfa_slot, rs_hook_sys_newfstatat, orig_sys_nfa);
			sct_nfa_active = false;
			g_sct_nfa_slot = NULL;
		}
		if (sct_gp_active && g_sct_gp_slot && orig_sys_gp) {
			rs_sct_write_slot(g_sct_gp_slot, g_sct_gp_hook, orig_sys_gp);
			sct_gp_active = false;
			g_sct_gp_slot = NULL;
			g_sct_gp_hook = NULL;
			g_prio_fast_gp = false;
		}
		if (sct_sp_active && g_sct_sp_slot && orig_sys_sp) {
			rs_sct_write_slot(g_sct_sp_slot, g_sct_sp_hook, orig_sys_sp);
			sct_sp_active = false;
			g_sct_sp_slot = NULL;
			g_sct_sp_hook = NULL;
			g_prio_fast_sp = false;
		}
		if (sct_io_active && g_sct_io_slot && orig_sys_io) {
			rs_sct_write_slot(g_sct_io_slot, g_sct_io_hook, orig_sys_io);
			sct_io_active = false;
			g_sct_io_slot = NULL;
			g_sct_io_hook = NULL;
			g_prio_fast_io = false;
		}
		if (sct_fa2_active && g_sct_fa2_slot && orig_sys_fa2) {
			rs_sct_write_slot(g_sct_fa2_slot, rs_hook_sys_faccessat2, orig_sys_fa2);
			sct_fa2_active = false;
			g_sct_fa2_slot = NULL;
		}
		if (sct_fa_active && g_sct_fa_slot && orig_sys_fa) {
			rs_sct_write_slot(g_sct_fa_slot, rs_hook_sys_faccessat, orig_sys_fa);
			sct_fa_active = false;
			g_sct_fa_slot = NULL;
		}
#endif
		bl_hook_active = false;
		spa_hook_active = false;
		xattr_hook_active = false;
		sct_fa_active = false;
		sct_fa2_active = false;
		sct_gp_active = false;
		sct_sp_active = false;
		sct_io_active = false;
		sct_nfa_active = false;
		sct_stx_active = false;
		sct_fstat_active = false;
		sct_open_active = false;
		sct_open2_active = false;
		sct_sfs_active = false;
		sct_fsfs_active = false;
		sct_gd64_active = false;
		sct_rl_active = false;
mnt_ops_active = false;
maps_ops_active = false;
smaps_ops_active = false;
fdinfo_ops_active = false;
sct_gx_active = false;
sct_lgx_active = false;
sct_lx_active = false;
sct_llx_active = false;
sct_mk_active = false;
sct_ul_active = false;
sct_rn_active = false;
sct_rn2_active = false;
sct_fcm_active = false;
sct_fcm2_active = false;
sct_utm_active = false;
sct_sm_active = false;
sct_lm_active = false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
g_sct_fa_slot = NULL;
		g_sct_fa2_slot = NULL;
		g_sct_gp_slot = NULL;
		g_sct_sp_slot = NULL;
		g_sct_io_slot = NULL;
		g_sct_nfa_slot = NULL;
		g_sct_stx_slot = NULL;
		g_sct_open_slot = NULL;
		g_sct_open2_slot = NULL;
		g_sct_sfs_slot = NULL;
		g_sct_fsfs_slot = NULL;
		g_sct_gd64_slot = NULL;
		g_sct_rl_slot = NULL;
		g_sct_fstat_slot = NULL;
		g_mounts_show_slot = NULL;
		g_maps_show_slot = NULL;
		g_smaps_show_slot = NULL;
#endif
		synchronize_rcu();
		rs_call_sync_rcu_tasks();
		msleep(20);
		while (rs_total_inflight() > 0 && retry++ < 200)
			msleep(10);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
		orig_sys_fa = NULL;
		orig_sys_fa2 = NULL;
		orig_sys_gp = NULL;
		orig_sys_sp = NULL;
		orig_sys_io = NULL;
		orig_sys_nfa = NULL;
		orig_sys_stx = NULL;
		orig_sys_fstat = NULL;
		orig_sys_open = NULL;
		orig_sys_open2 = NULL;
		orig_sys_sfs = NULL;
		orig_sys_fsfs = NULL;
		orig_sys_gd64 = NULL;
		orig_sys_rl = NULL;
orig_m_show = NULL;
orig_maps_show = NULL;
orig_smaps_show = NULL;
orig_fdinfo_ri = NULL;
orig_fdinfo_r = NULL;
orig_sys_gx = NULL;
orig_sys_lgx = NULL;
orig_sys_lx = NULL;
orig_sys_llx = NULL;
orig_sys_mk = NULL;
orig_sys_ul = NULL;
orig_sys_rn = NULL;
orig_sys_rn2 = NULL;
orig_sys_fcm = NULL;
orig_sys_fcm2 = NULL;
orig_sys_utm = NULL;
orig_sys_sm = NULL;
orig_sys_lm = NULL;
#endif
if (rs_total_inflight() > 0)
pr_warn("rs_vfs: unloading with inflight=%ld\n", rs_total_inflight());
}
if (swa_registered) {
unregister_kretprobe(&rp_swa);
swa_registered = false;
}
if (se_registered) {
unregister_kprobe(&kp_se);
se_registered = false;
}
if (smaps_kp_registered) {
unregister_kretprobe(&rp_show_smap);
smaps_kp_registered = false;
}
if (maps_kp_registered) {
unregister_kretprobe(&rp_show_map);
maps_kp_registered = false;
}
if (vfsstat_registered) {
unregister_kretprobe(&rp_vfsstat);
vfsstat_registered = false;
}
if (vfsmnt_registered) {
unregister_kretprobe(&rp_vfsmnt);
vfsmnt_registered = false;
}
if (mountinfo_registered) {
unregister_kretprobe(&rp_mountinfo);
mountinfo_registered = false;
}
if (vfs_statfs_registered) {
unregister_kretprobe(&rp_vfs_statfs);
vfs_statfs_registered = false;
}
if (readlink_registered) {
unregister_kretprobe(&rp_readlinkat);
readlink_registered = false;
}
if (ioprio_registered) {
unregister_kretprobe(&rp_ioprio);
ioprio_registered = false;
}
if (setprio_registered) {
unregister_kretprobe(&rp_setprio);
setprio_registered = false;
}
if (getprio_registered) {
unregister_kretprobe(&rp_getprio);
getprio_registered = false;
}
if (fa2_registered) {
unregister_kretprobe(&rp_fa2);
fa2_registered = false;
}
if (fa_registered) {
unregister_kretprobe(&rp_fa);
fa_registered = false;
}
if (getname_registered) {
unregister_kretprobe(&rp_getname);
getname_registered = false;
}
if (exec_registered) {
unregister_kprobe(&kp_exec);
exec_registered = false;
}
if (lookup_registered) {
unregister_kprobe(&kp_lookup);
lookup_registered = false;
}
if (statx_registered) {
unregister_kretprobe(&rp_statx);
statx_registered = false;
}
if (fstat_registered) {
unregister_kretprobe(&rp_fstat);
fstat_registered = false;
}
if (fstatat_registered) {
unregister_kretprobe(&rp_fstatat);
fstatat_registered = false;
}
if (open_registered) {
unregister_kprobe(&kp_open);
open_registered = false;
}
if (g_pool) {
vfree(g_pool);
g_pool = NULL;
}
if (g_buckets) {
vfree(g_buckets);
g_buckets = NULL;
}
if (g_rm_dirs) {
vfree(g_rm_dirs);
g_rm_dirs = NULL;
}
if (g_rm_buckets) {
vfree(g_rm_buckets);
g_rm_buckets = NULL;
}
if (g_str_arena) {
vfree(g_str_arena);
g_str_arena = NULL;
}
if (g_hide_pool) {
vfree(g_hide_pool);
g_hide_pool = NULL;
}
if (g_kstat_pool) {
vfree(g_kstat_pool);
g_kstat_pool = NULL;
}
if (g_kstat_buckets) {
vfree(g_kstat_buckets);
g_kstat_buckets = NULL;
}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
rs_gd_state_clear_all();
#endif
if (g_dir_pool) {
vfree(g_dir_pool);
g_dir_pool = NULL;
}
if (g_dir_buckets) {
vfree(g_dir_buckets);
g_dir_buckets = NULL;
}
if (g_dir_add_pool) {
vfree(g_dir_add_pool);
g_dir_add_pool = NULL;
}
if (g_dir_arena) {
vfree(g_dir_arena);
g_dir_arena = NULL;
}
if (g_mount_hides) {
	vfree(g_mount_hides);
	g_mount_hides = NULL;
}
if (g_swa_pool) {
		vfree(g_swa_pool);
		g_swa_pool = NULL;
	}
	if (g_swa_attr_rules) {
		vfree(g_swa_attr_rules);
		g_swa_attr_rules = NULL;
		g_swa_attr_count = 0;
	}
	if (g_type_attr_pool) {
		vfree(g_type_attr_pool);
		g_type_attr_pool = NULL;
		g_type_attr_count = 0;
		memset(g_type_attr_buckets, 0, sizeof(g_type_attr_buckets));
	}
	if (g_swa_exc_pool) {
		vfree(g_swa_exc_pool);
		g_swa_exc_pool = NULL;
		g_swa_exc_count = 0;
		memset(g_swa_exc_buckets, 0, sizeof(g_swa_exc_buckets));
	}
}

static int __init rs_vfs_init(void)
{
int ret, se_ret, swa_ret;
u16 su_cnt = 0, hu_cnt = 0;

BUILD_BUG_ON(offsetof(struct filename, name) != 0);
BUILD_BUG_ON(offsetof(struct filename, uptr) != 8);
BUILD_BUG_ON(offsetof(struct filename, iname) != 32);
	BUILD_BUG_ON(offsetof(struct pt_regs, regs[0]) != 0);
	BUILD_BUG_ON(offsetof(struct pt_regs, regs[1]) != 8);
	BUILD_BUG_ON(offsetof(struct seq_operations, show) != 24);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	BUILD_BUG_ON(sizeof(struct rs_uapi_statfs) != 120);
	BUILD_BUG_ON(offsetof(struct rs_dirent64, d_name) != 19);
#endif

g_pool = NULL;
g_buckets = NULL;
g_rule_cap = 0;
g_hash_mask = 0;
g_rm_dirs = NULL;
g_rm_buckets = NULL;
g_rm_dir_cap = 0;
g_rm_mask = 0;
g_str_arena = NULL;
g_str_arena_cap = 0;
g_str_arena_used = 0;
g_kstat_pool = NULL;
g_kstat_buckets = NULL;
g_kstat_cap = 0;
g_kstat_mask = 0;
g_dir_pool = NULL;
g_dir_buckets = NULL;
g_dir_add_pool = NULL;
g_dir_arena = NULL;
g_dir_arena_cap = 0;
g_dir_arena_used = 0;
g_dir_cap = 0;
g_dir_mask = 0;
g_dir_add_cap = 0;
g_dir_count = 0;
g_dir_add_count = 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
memset(g_gd_buckets, 0, sizeof(g_gd_buckets));
g_gd_live_count = 0;
g_gd_seq = 0;
#endif
memset(g_hide_buckets, 0, sizeof(g_hide_buckets));
memset(g_swa_buckets, 0, sizeof(g_swa_buckets));
	memset(g_type_attr_buckets, 0, sizeof(g_type_attr_buckets));
	g_swa_count = 0;
	g_swa_attr_rules = NULL;
	g_swa_attr_count = 0;
	g_type_attr_pool = NULL;
	g_type_attr_count = 0;
	memset(g_swa_exc_buckets, 0, sizeof(g_swa_exc_buckets));
	g_swa_exc_pool = NULL;
	g_swa_exc_count = 0;
	g_vfs_sct_active = false;
g_swa_exact_delta = false;
g_rule_count = 0;
g_kstat_count = 0;
g_mount_hide_count = 0;
g_open_rule_count = 0;
g_skipped_count = 0;
g_rm_dir_count = 0;
g_hide_count = 0;
open_registered = false;
lookup_registered = false;
exec_registered = false;
getname_registered = false;
fa_registered = false;
fa2_registered = false;
getprio_registered = false;
setprio_registered = false;
ioprio_registered = false;
fstatat_registered = false;
fstat_registered = false;
statx_registered = false;
readlink_registered = false;
vfs_statfs_registered = false;
mountinfo_registered = false;
vfsmnt_registered = false;
vfsstat_registered = false;
se_registered = false;
swa_registered = false;
bl_hook_active = false;
	spa_hook_active = false;
	xattr_hook_active = false;
	sct_fa_active = false;
	sct_fa2_active = false;
	sct_gp_active = false;
	sct_sp_active = false;
	sct_io_active = false;
	sct_nfa_active = false;
	sct_stx_active = false;
	sct_fstat_active = false;
	sct_open_active = false;
	sct_open2_active = false;
	sct_sfs_active = false;
	sct_fsfs_active = false;
	sct_gd64_active = false;
	sct_rl_active = false;
	mnt_ops_active = false;
	maps_ops_active = false;
	smaps_ops_active = false;
maps_kp_registered = false;
smaps_kp_registered = false;
fdinfo_ops_active = false;
sct_gx_active = false;
sct_lgx_active = false;
sct_lx_active = false;
sct_llx_active = false;
sct_mk_active = false;
sct_ul_active = false;
sct_rn_active = false;
sct_rn2_active = false;
sct_fcm_active = false;
sct_fcm2_active = false;
sct_utm_active = false;
sct_sm_active = false;
sct_lm_active = false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
g_mounts_show_slot = NULL;
orig_m_show = NULL;
g_maps_show_slot = NULL;
orig_maps_show = NULL;
g_smaps_show_slot = NULL;
orig_smaps_show = NULL;
g_fdinfo_ri_slot = NULL;
orig_fdinfo_ri = NULL;
g_fdinfo_r_slot = NULL;
orig_fdinfo_r = NULL;
g_sct_gx_slot = NULL; orig_sys_gx = NULL;
g_sct_lgx_slot = NULL; orig_sys_lgx = NULL;
g_sct_lx_slot = NULL; orig_sys_lx = NULL;
g_sct_llx_slot = NULL; orig_sys_llx = NULL;
g_sct_mk_slot = NULL; orig_sys_mk = NULL;
g_sct_ul_slot = NULL; orig_sys_ul = NULL;
g_sct_rn_slot = NULL; orig_sys_rn = NULL;
g_sct_rn2_slot = NULL; orig_sys_rn2 = NULL;
g_sct_fcm_slot = NULL; orig_sys_fcm = NULL;
g_sct_fcm2_slot = NULL; orig_sys_fcm2 = NULL;
g_sct_utm_slot = NULL; orig_sys_utm = NULL;
g_sct_sm_slot = NULL; orig_sys_sm = NULL;
g_sct_lm_slot = NULL; orig_sys_lm = NULL;
#endif
	g_swa_ids_ready = false;

(void)rs_resolve_fs_syms();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
g_mnt_id_off = RS_MNT_OFF_INVALID;

rs_probe_mnt_id_offset();
#endif

if ((rules_file && rules_file[0]) || (src_path && src_path[0] && dst_path && dst_path[0])) {
if (rules_file && rules_file[0]) {
ret = rs_load_rules_file(rules_file);
if (ret < 0)
pr_warn("rs_vfs: load rules_file failed: %d\n", ret);
} else {
if (rs_alloc_vfs_tables(4, 0, 4, RS_VFS_MAX_PATH * 4) == 0)
rs_add_rule(src_path, dst_path, 0);
}
if (g_rule_count <= 0) {
vfree(g_pool);
g_pool = NULL;
vfree(g_buckets);
g_buckets = NULL;
}
if (g_rm_dir_count <= 0) {
vfree(g_rm_dirs);
g_rm_dirs = NULL;
vfree(g_rm_buckets);
g_rm_buckets = NULL;
}
if (g_rule_count <= 0 && g_rm_dir_count <= 0) {
vfree(g_str_arena);
g_str_arena = NULL;
}
if (g_kstat_count <= 0) {
vfree(g_kstat_pool);
g_kstat_pool = NULL;
vfree(g_kstat_buckets);
g_kstat_buckets = NULL;
}
}

if (hide_se) {
g_hide_pool = vzalloc(sizeof(*g_hide_pool) * RS_HIDE_MAX_TYPES);
if (!g_hide_pool) {
rs_vfs_cleanup_all();
return -ENOMEM;
}
rs_add_hide_type("zygisk_file");
rs_add_hide_type("rs_core");
rs_add_hide_type("xposed_file");
rs_add_hide_type("xposed_data");
if (hide_file && hide_file[0])
rs_load_hide_file(hide_file);
rs_init_swa_selinux_ids();
}

mutex_lock(&g_su_cfg_mutex);
if (g_rule_count <= 0 && g_rm_dir_count <= 0 && g_hide_count <= 0 &&
    g_kstat_count <= 0 && g_mount_hide_count <= 0 &&
    !READ_ONCE(hide_zw) && !READ_ONCE(spoof_stat) &&
    !rs_su_is_active_locked() && !rs_hide_uid_is_active_locked() &&
    !rs_root_is_active_locked()) {
mutex_unlock(&g_su_cfg_mutex);
rs_vfs_cleanup_all();
return -EINVAL;
}
ret = rs_sync_su_probes_locked();
g_module_ready = true;
{
const struct rs_su_cfg *sc = rcu_dereference_protected(
g_su_cfg, lockdep_is_held(&g_su_cfg_mutex));
const struct rs_hide_uid_cfg *hc = rcu_dereference_protected(
g_hide_uid_cfg, lockdep_is_held(&g_su_cfg_mutex));
if (sc && sc->target_len > 0)
su_cnt = sc->uid_count;
if (hc)
hu_cnt = hc->uid_count;
}
mutex_unlock(&g_su_cfg_mutex);
if (ret < 0)
goto err_cleanup;

if (g_hide_count > 0) {
bool force_kprobe = (se_mode && strcmp(se_mode, "kprobe") == 0);

if (se_mode && se_mode[0] && strcmp(se_mode, "bl_fast") != 0 &&
    strcmp(se_mode, "none") != 0 && !force_kprobe)
pr_warn("rs_vfs: unknown se_mode='%s', defaulting to bl_fast\n", se_mode);
if (force_kprobe || !rs_try_install_bl_hook()) {
se_hook_is_core = true;
kp_se.symbol_name = "security_context_to_sid_core";
se_ret = register_kprobe(&kp_se);
if (se_ret < 0) {
se_hook_is_core = false;
kp_se.symbol_name = "security_context_to_sid";
se_ret = register_kprobe(&kp_se);
}
if (se_ret == 0)
se_registered = true;
else
pr_warn("rs_vfs: SELinux context hide kprobe failed: %d\n", se_ret);

if (g_swa_ids_ready) {
swa_ret = register_kretprobe(&rp_swa);
if (swa_ret == 0)
swa_registered = true;
else
pr_warn("rs_vfs: register_kretprobe(sel_write_access) failed: %d\n",
swa_ret);
}
}
}

if (!open_registered && !lookup_registered && !exec_registered &&
	    !getname_registered && !fa_registered && !fa2_registered &&
	    !sct_fa_active && !sct_fa2_active && !sct_gp_active &&
	    !sct_sp_active && !sct_io_active && !sct_nfa_active &&
	    !sct_stx_active && !sct_fstat_active && !sct_open_active && !sct_open2_active && !sct_sfs_active && !sct_fsfs_active && !sct_gd64_active && !sct_rl_active && !sct_gx_active && !sct_lgx_active && !sct_lx_active && !sct_llx_active && !sct_mk_active && !sct_ul_active && !sct_rn_active && !sct_rn2_active && !sct_fcm_active && !sct_fcm2_active && !sct_utm_active && !sct_sm_active && !sct_lm_active && !fdinfo_ops_active && !mnt_ops_active && !maps_ops_active && !smaps_ops_active && !maps_kp_registered && !smaps_kp_registered && !getprio_registered &&
	    !setprio_registered && !ioprio_registered && !fstatat_registered &&
	    !fstat_registered && !statx_registered && !readlink_registered &&
	    !vfs_statfs_registered && !mountinfo_registered && !vfsmnt_registered &&
	    !vfsstat_registered && !bl_hook_active && !se_registered && !swa_registered) {
ret = -ENOENT;
goto err_cleanup;
}

pr_info("rs_vfs: active! hash_rules=%d rm_dirs=%d open_rules=%d skipped=%d exec_hook=%d se_hide=%d zw=%d mnt_hide=%d mode=%s xattr=%d fa_sct=%d fa2_sct=%d prio_sct=%d su_uids=%u hide_uids=%u\n",
g_rule_count, g_rm_dir_count, g_open_rule_count, g_skipped_count,
exec_registered ? 1 : 0, g_hide_count, READ_ONCE(hide_zw) ? 1 : 0,
READ_ONCE(hide_mounts) ? 1 : 0,
bl_hook_active ? "bl_fast" :
(se_registered ? (se_hook_is_core ? "kp_core" : "kp_sid") : "off"),
xattr_hook_active ? 1 : 0, sct_fa_active ? 1 : 0, sct_fa2_active ? 1 : 0, (sct_gp_active || sct_io_active) ? 1 : 0, su_cnt, hu_cnt);
return 0;

err_cleanup:
rs_vfs_cleanup_all();
return ret;
}

static void __exit rs_vfs_exit(void)
{
unsigned long se_total = (unsigned long)atomic_read(&hit_se);
int cpu;

rs_vfs_cleanup_all();
for_each_possible_cpu(cpu)
se_total += READ_ONCE(per_cpu(pcpu_hit_se, cpu));
pr_info("rs_vfs: unloaded, hits open=%d lookup=%d exec=%d su=%d se=%lu swa=%d huid=%d zw=%d kstat=%d mnt=%d\n",
atomic_read(&hit_open), atomic_read(&hit_lookup),
atomic_read(&hit_exec), atomic_read(&hit_su), se_total,
atomic_read(&hit_swa), atomic_read(&hit_hide_uid),
atomic_read(&hit_zw), atomic_read(&hit_kstat), atomic_read(&hit_mount));
}

module_init(rs_vfs_init);
module_exit(rs_vfs_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("rz-port");
MODULE_DESCRIPTION("GKI 5.10-6.18 O(1) hash VFS redirect, SELinux stealth & SU whitelist");
