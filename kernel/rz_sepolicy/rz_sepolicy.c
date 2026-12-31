// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/version.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/types.h>

#include "security.h"
#include "avc_ss.h"
#include "services.h"
#include "policydb.h"
#include "avtab.h"
#include "ebitmap.h"
#include "symtab.h"
#include "constraint.h"

#define RZ_MAX_RULES_FILE (512 * 1024)
#define RZ_MAX_DELTA      2048
#define RZ_MAX_EXC        1024
#define RZ_ATTR_SCAN_MAX  4096
#define RZ_DELTA_HASH_SZ  256
#define RZ_DELTA_HASH_MSK (RZ_DELTA_HASH_SZ - 1)
#define RZ_MAX_DELTA_BUF  (128 * 1024)

static char *rules_file;
static char *delta_file;
module_param(rules_file, charp, 0000);
MODULE_PARM_DESC(rules_file, "Optional path to flattened rules file");
module_param(delta_file, charp, 0000);
MODULE_PARM_DESC(delta_file, "Optional output path for exact policy delta");

static unsigned long (*p_kln)(const char *name);
static struct selinux_state *p_selinux_state;
static struct kmem_cache **p_avtab_node_cachep;
static typeof(avc_ss_reset) *p_avc_ss_reset;
static typeof(avtab_search_node) *p_avtab_search_node;
static typeof(ebitmap_set_bit) *p_ebitmap_set_bit;
static typeof(symtab_insert) *p_symtab_insert;
static typeof(filp_open) *p_filp_open;
static typeof(filp_close) *p_filp_close;
static typeof(kernel_read) *p_kernel_read;
static typeof(kernel_write) *p_kernel_write;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0) && defined(__clang__)
#define RS_LEGACY_NOCFI noinline __attribute__((no_sanitize("cfi")))
#else
#define RS_LEGACY_NOCFI inline
#endif

static RS_LEGACY_NOCFI unsigned long rz_call_kln(const char *name)
{
return p_kln(name);
}

static RS_LEGACY_NOCFI void rz_call_avc_ss_reset(u32 seqno)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
p_avc_ss_reset(seqno);
#else
p_avc_ss_reset(p_selinux_state->avc, seqno);
#endif
}

static RS_LEGACY_NOCFI struct avtab_node *rz_call_avtab_search_node(struct avtab *h,
    struct avtab_key *key)
{
return p_avtab_search_node(h, key);
}

static RS_LEGACY_NOCFI int rz_call_ebitmap_set_bit(struct ebitmap *e,
   unsigned long bit, int value)
{
return p_ebitmap_set_bit(e, bit, value);
}

static RS_LEGACY_NOCFI int rz_call_symtab_insert(struct symtab *s,
 char *name, void *datum)
{
return p_symtab_insert(s, name, datum);
}

static RS_LEGACY_NOCFI struct file *rz_call_filp_open(const char *filename,
      int flags, umode_t mode)
{
return p_filp_open(filename, flags, mode);
}

static RS_LEGACY_NOCFI int rz_call_filp_close(struct file *filp, fl_owner_t id)
{
return p_filp_close(filp, id);
}

static RS_LEGACY_NOCFI ssize_t rz_call_kernel_read(struct file *file, void *buf,
   size_t count, loff_t *pos)
{
return p_kernel_read(file, buf, count, pos);
}

static RS_LEGACY_NOCFI ssize_t rz_call_kernel_write(struct file *file, const void *buf,
    size_t count, loff_t *pos)
{
return p_kernel_write(file, buf, count, pos);
}

struct rz_delta_rec {
u16 src_val;
u16 tgt_val;
u16 cls_val;
u32 add_allow;
u32 add_auditallow;
u32 clr_auditdeny;
s16 next;
};

struct rz_exc_rec {
	u16 attr_src;
	u16 attr_tgt;
	u16 exc_src;
	u16 exc_tgt;
	u16 cls_val;
	u32 exc_allow;
	u32 exc_aa;
	u32 exc_ad;
};

static struct rz_delta_rec *g_delta_recs;
static struct rz_exc_rec *g_exc_recs;
static int g_exc_cnt;
static s16 g_delta_heads[RZ_DELTA_HASH_SZ];
static int g_delta_cnt;
static u16 g_rs_core_val;
static u16 g_zygisk_file_val;

static void rz_delta_init(void)
{
int i;

g_delta_recs = NULL;
g_delta_cnt = 0;
for (i = 0; i < RZ_DELTA_HASH_SZ; i++)
g_delta_heads[i] = -1;
if (!delta_file || !delta_file[0])
return;
g_delta_recs = vzalloc(sizeof(*g_delta_recs) * RZ_MAX_DELTA);
	g_exc_recs = vzalloc(sizeof(*g_exc_recs) * RZ_MAX_EXC);
	g_exc_cnt = 0;
}

static void rz_delta_free(void)
{
if (g_delta_recs) {
vfree(g_delta_recs);
g_delta_recs = NULL;
}
g_delta_cnt = 0;
	if (g_exc_recs) {
		vfree(g_exc_recs);
		g_exc_recs = NULL;
	}
	g_exc_cnt = 0;
}

static void rz_record_exc(u16 attr_src, u16 attr_tgt, u16 exc_src, u16 exc_tgt,
			  u16 cls_val, u16 specified, u32 bit)
{
	int i;
	struct rz_exc_rec *er;

	if (!g_exc_recs || !bit)
		return;
	for (i = 0; i < g_exc_cnt; i++) {
		er = &g_exc_recs[i];
		if (er->attr_src == attr_src && er->attr_tgt == attr_tgt &&
		    er->exc_src == exc_src && er->exc_tgt == exc_tgt &&
		    er->cls_val == cls_val)
			goto set_bit;
	}
	if (g_exc_cnt >= RZ_MAX_EXC)
		return;
	er = &g_exc_recs[g_exc_cnt++];
	memset(er, 0, sizeof(*er));
	er->attr_src = attr_src;
	er->attr_tgt = attr_tgt;
	er->exc_src = exc_src;
	er->exc_tgt = exc_tgt;
	er->cls_val = cls_val;
set_bit:
	if (specified == AVTAB_ALLOWED) er->exc_allow |= bit;
	else if (specified == AVTAB_AUDITALLOW) er->exc_aa |= bit;
	else if (specified == AVTAB_AUDITDENY) er->exc_ad |= bit;
}

static void rz_record_delta(const struct avtab_key *key, u32 delta)
{
u32 h;
s16 idx;
struct rz_delta_rec *r;

if (!g_delta_recs || !delta)
return;
if (key->source_type == g_rs_core_val || key->source_type == g_zygisk_file_val ||
    key->target_type == g_rs_core_val || key->target_type == g_zygisk_file_val)
return;
if (key->specified != AVTAB_ALLOWED &&
    key->specified != AVTAB_AUDITALLOW &&
    key->specified != AVTAB_AUDITDENY)
return;

h = (((u32)key->source_type * 131U) ^ ((u32)key->target_type * 31U) ^
     (u32)key->target_class) & RZ_DELTA_HASH_MSK;
for (idx = g_delta_heads[h]; idx >= 0; idx = g_delta_recs[idx].next) {
r = &g_delta_recs[idx];
if (r->src_val == key->source_type &&
    r->tgt_val == key->target_type &&
    r->cls_val == key->target_class)
goto apply_mask;
}
if (g_delta_cnt >= RZ_MAX_DELTA)
return;

idx = (s16)g_delta_cnt++;
r = &g_delta_recs[idx];
r->src_val = key->source_type;
r->tgt_val = key->target_type;
r->cls_val = key->target_class;
r->next = g_delta_heads[h];
g_delta_heads[h] = idx;

apply_mask:
if (key->specified == AVTAB_ALLOWED)
r->add_allow |= delta;
else if (key->specified == AVTAB_AUDITALLOW)
r->add_auditallow |= delta;
else if (key->specified == AVTAB_AUDITDENY)
r->clr_auditdeny |= delta;
}

static void rz_flush_delta_file(struct policydb *db, bool is_fresh)
{
char *out;
struct file *f;
size_t off = 0, written = 0;
loff_t pos = 0;
int i;

if (!g_delta_recs || !delta_file || !delta_file[0] ||
    !p_filp_open || !p_filp_close || !p_kernel_write)
return;

out = vzalloc(RZ_MAX_DELTA_BUF);
if (!out)
return;

off += scnprintf(out + off, RZ_MAX_DELTA_BUF - off, "# fresh=%d\n", is_fresh ? 1 : 0);
for (i = 0; i < g_delta_cnt && off + 192 < RZ_MAX_DELTA_BUF; i++) {
const struct rz_delta_rec *r = &g_delta_recs[i];
const char *sn, *tn, *cn;

if (!r->add_allow && !r->add_auditallow && !r->clr_auditdeny)
continue;
if (r->src_val == 0 || r->src_val > db->p_types.nprim ||
    r->tgt_val == 0 || r->tgt_val > db->p_types.nprim ||
    r->cls_val == 0 || r->cls_val > db->p_classes.nprim)
continue;
sn = db->sym_val_to_name[SYM_TYPES][r->src_val - 1];
tn = db->sym_val_to_name[SYM_TYPES][r->tgt_val - 1];
cn = db->sym_val_to_name[SYM_CLASSES][r->cls_val - 1];
if (!sn || !tn || !cn)
continue;
off += scnprintf(out + off, RZ_MAX_DELTA_BUF - off,
 "%s %s %s %x %x %x\n",
 sn, tn, cn, r->add_allow, r->add_auditallow, r->clr_auditdeny);
}

for (i = 0; g_exc_recs && i < g_exc_cnt && off + 256 < RZ_MAX_DELTA_BUF; i++) {
	const struct rz_exc_rec *er = &g_exc_recs[i];
	const char *asn, *atn, *esn, *etn, *cn;

	if (er->attr_src == 0 || er->attr_src > db->p_types.nprim ||
	    er->attr_tgt == 0 || er->attr_tgt > db->p_types.nprim ||
	    er->exc_src == 0 || er->exc_src > db->p_types.nprim ||
	    er->exc_tgt == 0 || er->exc_tgt > db->p_types.nprim ||
	    er->cls_val == 0 || er->cls_val > db->p_classes.nprim)
		continue;
	asn = db->sym_val_to_name[SYM_TYPES][er->attr_src - 1];
	atn = db->sym_val_to_name[SYM_TYPES][er->attr_tgt - 1];
	esn = db->sym_val_to_name[SYM_TYPES][er->exc_src - 1];
	etn = db->sym_val_to_name[SYM_TYPES][er->exc_tgt - 1];
	cn = db->sym_val_to_name[SYM_CLASSES][er->cls_val - 1];
	if (!asn || !atn || !esn || !etn || !cn)
		continue;
	off += scnprintf(out + off, RZ_MAX_DELTA_BUF - off,
			 "X %s %s %s %s %s %x %x %x\n",
			 asn, atn, cn, esn, etn,
			 er->exc_allow, er->exc_aa, er->exc_ad);
}

f = rz_call_filp_open(delta_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
if (!IS_ERR(f)) {
while (written < off) {
ssize_t w = rz_call_kernel_write(f, out + written, off - written, &pos);

if (w <= 0)
break;
written += (size_t)w;
}
rz_call_filp_close(f, NULL);
}
vfree(out);
}

static int rz_resolve_symbols(void)
{
struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
int ret = register_kprobe(&kp);
if (ret < 0)
return ret;
p_kln = (unsigned long (*)(const char *))kp.addr;
unregister_kprobe(&kp);
if (!p_kln)
return -ENOENT;

p_selinux_state = (void *)rz_call_kln("selinux_state");
p_avtab_node_cachep = (void *)rz_call_kln("avtab_node_cachep");
p_avc_ss_reset = (void *)rz_call_kln("avc_ss_reset");
p_avtab_search_node = (void *)rz_call_kln("avtab_search_node");
p_ebitmap_set_bit = (void *)rz_call_kln("ebitmap_set_bit");
p_symtab_insert = (void *)rz_call_kln("symtab_insert");
p_filp_open = (void *)rz_call_kln("filp_open");
p_filp_close = (void *)rz_call_kln("filp_close");
p_kernel_read = (void *)rz_call_kln("kernel_read");
p_kernel_write = (void *)rz_call_kln("kernel_write");

if (!p_selinux_state || !p_avtab_node_cachep || !*p_avtab_node_cachep ||
    !p_avc_ss_reset || !p_avtab_search_node || !p_ebitmap_set_bit ||
    !p_symtab_insert)
return -ENOENT;
return 0;
}

static void *rz_symtab_search(struct symtab *s, const char *name)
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

static inline u32 rz_avtab_hash(const struct avtab_key *keyp, u32 mask)
{
static const u32 c1 = 0xcc9e2d51;
static const u32 c2 = 0x1b873593;
static const u32 r1 = 15;
static const u32 r2 = 13;
static const u32 m = 5;
static const u32 n = 0xe6546b64;
u32 hash = 0;

#define mix(input) { \
u32 v = input; \
v *= c1; \
v = (v << r1) | (v >> (32 - r1)); \
v *= c2; \
hash ^= v; \
hash = (hash << r2) | (hash >> (32 - r2)); \
hash = hash * m + n; \
}
mix(keyp->target_class);
mix(keyp->target_type);
mix(keyp->source_type);
#undef mix

hash ^= hash >> 16;
hash *= 0x85ebca6b;
hash ^= hash >> 13;
hash *= 0xc2b2ae35;
hash ^= hash >> 16;
return hash & mask;
}

static int g_constraints_updated;

static int rz_ebitmap_get_bit(const struct ebitmap *e, unsigned long bit)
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

static void rz_sync_constraint_list(struct constraint_node *list, u32 type_val, u32 attr_val)
{
struct constraint_node *n;
struct constraint_expr *e;

for (n = list; n; n = n->next) {
for (e = n->expr; e; e = e->next) {
if (e->expr_type != CEXPR_NAMES)
continue;
if (!(e->attr & CEXPR_TYPE))
continue;
if (e->type_names) {
if (e->type_names->flags)
continue;
if (rz_ebitmap_get_bit(&e->type_names->negset, attr_val - 1))
continue;
if (rz_ebitmap_get_bit(&e->type_names->types, attr_val - 1) ||
    rz_ebitmap_get_bit(&e->names, attr_val - 1)) {
if (rz_call_ebitmap_set_bit(&e->names, type_val - 1, 1) == 0)
g_constraints_updated++;
}
} else if (rz_ebitmap_get_bit(&e->names, attr_val - 1)) {
if (rz_call_ebitmap_set_bit(&e->names, type_val - 1, 1) == 0)
g_constraints_updated++;
}
}
}
}

static void rz_sync_constraints(struct policydb *db, u32 type_val, u32 attr_val)
{
u32 i;
struct hashtab_node *cur;

if (!db || !db->p_classes.table.htable || type_val == 0 || attr_val == 0)
return;
for (i = 0; i < db->p_classes.table.size; i++) {
for (cur = db->p_classes.table.htable[i]; cur; cur = cur->next) {
struct class_datum *cd = cur->datum;

if (!cd)
continue;
rz_sync_constraint_list(cd->constraints, type_val, attr_val);
rz_sync_constraint_list(cd->validatetrans, type_val, attr_val);
}
}
}

static int rz_add_type_attr(struct policydb *db, const char *type_name,
    const char *attr_name)
{
struct type_datum *td, *ad;
int ret;

td = rz_symtab_search(&db->p_types, type_name);
ad = rz_symtab_search(&db->p_types, attr_name);
if (!td || !ad)
return -ENOENT;
if (td->value == 0 || td->value > db->p_types.nprim ||
    ad->value == 0 || ad->value > db->p_types.nprim)
return -ERANGE;

ret = rz_call_ebitmap_set_bit(&db->type_attr_map_array[td->value - 1],
      ad->value - 1, 1);
if (ret)
return ret;
ret = rz_call_ebitmap_set_bit(&db->type_attr_map_array[ad->value - 1],
      td->value - 1, 1);
if (ret)
return ret;
rz_sync_constraints(db, td->value, ad->value);
return 0;
}

static int rz_add_type_ex(struct policydb *db, const char *name,
  const char *attr1, const char *attr2, bool is_domain)
{
struct type_datum *td, *a1 = NULL, *a2 = NULL;
struct role_datum *role;
const char *role_name = is_domain ? "r" : "object_r";
char *name_copy = NULL;
char **new_names = NULL, **old_names;
struct type_datum **new_structs = NULL, **old_structs;
struct ebitmap *new_tattr = NULL, *old_tattr;
u32 old_val, new_val;
int ret;

role = rz_symtab_search(&db->p_roles, role_name);
if (!role) {
pr_err("rz_sepolicy: role %s not found\n", role_name);
return -ENOENT;
}

td = rz_symtab_search(&db->p_types, name);
if (td) {
if (attr1 && rz_add_type_attr(db, name, attr1) < 0)
pr_info("rz_sepolicy: attr %s missing for %s\n", attr1, name);
if (attr2 && rz_add_type_attr(db, name, attr2) < 0)
pr_info("rz_sepolicy: attr %s missing for %s\n", attr2, name);
if (is_domain && td->value > 0 && td->value <= db->p_types.nprim)
rz_call_ebitmap_set_bit(&role->types, td->value - 1, 1);
return 0;
}

old_val = db->p_types.nprim;
new_val = old_val + 1;
if (new_val > 65535)
return -ENOSPC;

if (attr1) {
a1 = rz_symtab_search(&db->p_types, attr1);
if (!a1)
pr_info("rz_sepolicy: attr %s not found for new type %s\n", attr1, name);
}
if (attr2) {
a2 = rz_symtab_search(&db->p_types, attr2);
if (!a2)
pr_info("rz_sepolicy: attr %s not found for new type %s\n", attr2, name);
}

name_copy = kstrdup(name, GFP_KERNEL);
td = kzalloc(sizeof(*td), GFP_KERNEL);
new_names = kvcalloc(new_val, sizeof(*new_names), GFP_KERNEL);
new_structs = kvcalloc(new_val, sizeof(*new_structs), GFP_KERNEL);
new_tattr = kvcalloc(new_val, sizeof(*new_tattr), GFP_KERNEL);
if (!name_copy || !td || !new_names || !new_structs || !new_tattr) {
ret = -ENOMEM;
goto err_free;
}

td->value = new_val;
td->primary = 1;
td->attribute = 0;
td->bounds = 0;

memcpy(new_names, db->sym_val_to_name[SYM_TYPES], old_val * sizeof(*new_names));
memcpy(new_structs, db->type_val_to_struct, old_val * sizeof(*new_structs));
memcpy(new_tattr, db->type_attr_map_array, old_val * sizeof(*new_tattr));

new_names[old_val] = name_copy;
new_structs[old_val] = td;

ret = rz_call_ebitmap_set_bit(&new_tattr[old_val], new_val - 1, 1);
if (ret)
goto err_free;
if (a1 && a1->value > 0 && a1->value <= old_val) {
ret = rz_call_ebitmap_set_bit(&new_tattr[old_val], a1->value - 1, 1);
if (ret)
goto err_free;
} else {
a1 = NULL;
}
if (a2 && a2->value > 0 && a2->value <= old_val) {
ret = rz_call_ebitmap_set_bit(&new_tattr[old_val], a2->value - 1, 1);
if (ret)
goto err_free;
} else {
a2 = NULL;
}

old_names = db->sym_val_to_name[SYM_TYPES];
old_structs = db->type_val_to_struct;
old_tattr = db->type_attr_map_array;

WRITE_ONCE(db->sym_val_to_name[SYM_TYPES], new_names);
WRITE_ONCE(db->type_val_to_struct, new_structs);
WRITE_ONCE(db->type_attr_map_array, new_tattr);
smp_wmb();
WRITE_ONCE(db->p_types.nprim, new_val);

ret = rz_call_symtab_insert(&db->p_types, name_copy, td);
if (ret) {
WRITE_ONCE(db->p_types.nprim, old_val);
smp_wmb();
WRITE_ONCE(db->sym_val_to_name[SYM_TYPES], old_names);
WRITE_ONCE(db->type_val_to_struct, old_structs);
WRITE_ONCE(db->type_attr_map_array, old_tattr);
synchronize_rcu();
goto err_free;
}

if (a1) {
ret = rz_call_ebitmap_set_bit(&db->type_attr_map_array[a1->value - 1], new_val - 1, 1);
if (ret)
pr_warn("rz_sepolicy: failed linking attr %s -> %s (%d)\n", attr1, name, ret);
else
rz_sync_constraints(db, new_val, a1->value);
}
if (a2) {
ret = rz_call_ebitmap_set_bit(&db->type_attr_map_array[a2->value - 1], new_val - 1, 1);
if (ret)
pr_warn("rz_sepolicy: failed linking attr %s -> %s (%d)\n", attr2, name, ret);
else
rz_sync_constraints(db, new_val, a2->value);
}
ret = rz_call_ebitmap_set_bit(&role->types, new_val - 1, 1);
if (ret)
pr_warn("rz_sepolicy: failed linking role %s -> %s (%d)\n", role_name, name, ret);

synchronize_rcu();
kvfree(old_names);
kvfree(old_structs);
kvfree(old_tattr);

pr_info("rz_sepolicy: added %s %s (val=%u, role=%s)\n",
is_domain ? "domain" : "type", name, new_val, role_name);
return 0;

err_free:
kvfree(new_tattr);
kvfree(new_structs);
kvfree(new_names);
kfree(td);
kfree(name_copy);
return ret;
}

static int rz_add_type(struct policydb *db, const char *name,
       const char *attr1, const char *attr2)
{
bool is_dom = (attr1 && strcmp(attr1, "domain") == 0) ||
      (attr2 && strcmp(attr2, "domain") == 0);
return rz_add_type_ex(db, name, attr1, attr2, is_dom);
}

static int rz_avtab_insert_ordered(struct policydb *db, struct avtab_key *key, u32 data)
{
struct avtab_node *cur, *prev, *newnode;
u32 hval;

if (!db->te_avtab.htable || !db->te_avtab.nslot)
return -EINVAL;

hval = rz_avtab_hash(key, db->te_avtab.mask);
for (prev = NULL, cur = db->te_avtab.htable[hval]; cur;
     prev = cur, cur = cur->next) {
if (key->source_type < cur->key.source_type)
break;
if (key->source_type == cur->key.source_type &&
    key->target_type < cur->key.target_type)
break;
if (key->source_type == cur->key.source_type &&
    key->target_type == cur->key.target_type &&
    key->target_class < cur->key.target_class)
break;
if (key->source_type == cur->key.source_type &&
    key->target_type == cur->key.target_type &&
    key->target_class == cur->key.target_class &&
    key->specified < cur->key.specified)
break;
}

newnode = kmem_cache_alloc(*p_avtab_node_cachep, GFP_KERNEL);
if (!newnode)
return -ENOMEM;

memset(newnode, 0, sizeof(*newnode));
newnode->key = *key;
newnode->datum.u.data = data;

if (prev) {
newnode->next = prev->next;
smp_wmb();
WRITE_ONCE(prev->next, newnode);
} else {
newnode->next = db->te_avtab.htable[hval];
smp_wmb();
WRITE_ONCE(db->te_avtab.htable[hval], newnode);
}
WRITE_ONCE(db->te_avtab.nel, db->te_avtab.nel + 1);

if (!rz_call_avtab_search_node(&db->te_avtab, key))
return -EFAULT;
return 1;
}

static u32 rz_effective_av_mask(struct policydb *db, u16 src_val, u16 tgt_val,
u16 cls_val, u16 specified)
{
struct ebitmap *smap, *tmap;
struct ebitmap_node *sn, *tn;
unsigned int si, ti;
u32 acc = (specified == AVTAB_AUDITDENY) ? ~0U : 0U;

if (src_val == 0 || src_val > db->p_types.nprim ||
    tgt_val == 0 || tgt_val > db->p_types.nprim ||
    cls_val == 0 || cls_val > db->p_classes.nprim)
return acc;

smap = &db->type_attr_map_array[src_val - 1];
tmap = &db->type_attr_map_array[tgt_val - 1];

for (sn = smap->node; sn; sn = sn->next) {
for (si = 0; si < EBITMAP_SIZE; si++) {
if (!ebitmap_node_get_bit(sn, sn->startbit + si))
continue;
for (tn = tmap->node; tn; tn = tn->next) {
for (ti = 0; ti < EBITMAP_SIZE; ti++) {
struct avtab_key k;
struct avtab_node *n;

if (!ebitmap_node_get_bit(tn, tn->startbit + ti))
continue;
k.source_type = (u16)(sn->startbit + si + 1);
k.target_type = (u16)(tn->startbit + ti + 1);
k.target_class = cls_val;
k.specified = specified;
n = rz_call_avtab_search_node(&db->te_avtab, &k);
if (!n)
continue;
if (specified == AVTAB_AUDITDENY)
acc &= READ_ONCE(n->datum.u.data);
else
acc |= READ_ONCE(n->datum.u.data);
}
}
}
}
return acc;
}

static u32 rz_count_attr_members(struct policydb *db, const struct type_datum *td)
{
	struct ebitmap *map;
	struct ebitmap_node *n;
	unsigned int i;
	u32 cnt = 0;

	if (!td->attribute)
		return 1;
	if (td->value == 0 || td->value > db->p_types.nprim)
		return 0;
	map = &db->type_attr_map_array[td->value - 1];
	for (n = map->node; n; n = n->next) {
		for (i = 0; i < EBITMAP_SIZE; i++) {
			u32 idx = n->startbit + i;

			if (!ebitmap_node_get_bit(n, idx))
				continue;
			if (idx >= db->p_types.nprim || !db->type_val_to_struct[idx])
				continue;
			if (!db->type_val_to_struct[idx]->attribute)
				cnt++;
		}
	}
	return cnt;
}

struct rz_pair {
	u16 sv;
	u16 tv;
};

static bool rz_try_record_attr_delta(struct policydb *db,
				     const struct type_datum *st,
				     const struct type_datum *tt,
				     u16 cls_val, u16 specified,
				     u32 bit, bool clear_bit)
{
	u32 sc, tc, chg_cnt = 0, unchg_cnt = 0, k;
	struct ebitmap *smap = NULL, *tmap = NULL;
	struct ebitmap_node *sn = NULL, *tn;
	unsigned int si = 0, ti;
	struct rz_pair *chg_buf = NULL, *unchg_buf = NULL;
	bool chg_ovf = false, unchg_ovf = false, handled = false;
	const u32 cap = 256;

	if (!g_delta_recs || !bit)
		return false;
	if (st->value == g_rs_core_val || st->value == g_zygisk_file_val ||
	    tt->value == g_rs_core_val || tt->value == g_zygisk_file_val)
		return true;
	if (specified != AVTAB_ALLOWED &&
	    specified != AVTAB_AUDITALLOW &&
	    specified != AVTAB_AUDITDENY)
		return true;

	sc = rz_count_attr_members(db, st);
	tc = rz_count_attr_members(db, tt);
	if (sc == 0 || tc == 0 || (u64)sc * (u64)tc > RZ_ATTR_SCAN_MAX)
		return false;

	chg_buf = kvmalloc(sizeof(*chg_buf) * cap, GFP_KERNEL);
	unchg_buf = kvmalloc(sizeof(*unchg_buf) * cap, GFP_KERNEL);
	if (!chg_buf || !unchg_buf)
		goto out;

	if (st->attribute)
		smap = &db->type_attr_map_array[st->value - 1];
	if (tt->attribute)
		tmap = &db->type_attr_map_array[tt->value - 1];
	if (smap && !smap->node) {
		handled = true;
		goto out;
	}

	for (sn = smap ? smap->node : NULL; ; sn = sn ? sn->next : NULL) {
		for (si = 0; si < (smap ? EBITMAP_SIZE : 1); si++) {
			u16 sv;

			if (smap) {
				u32 sidx = sn->startbit + si;

				if (!ebitmap_node_get_bit(sn, sidx) ||
				    sidx >= db->p_types.nprim ||
				    !db->type_val_to_struct[sidx] ||
				    db->type_val_to_struct[sidx]->attribute)
					continue;
				sv = (u16)(sidx + 1);
			} else {
				sv = (u16)st->value;
			}

			if (tmap) {
				for (tn = tmap->node; tn; tn = tn->next) {
					for (ti = 0; ti < EBITMAP_SIZE; ti++) {
						u32 tidx = tn->startbit + ti;
						u16 tv;
						u32 eff, d;

						if (!ebitmap_node_get_bit(tn, tidx) ||
						    tidx >= db->p_types.nprim ||
						    !db->type_val_to_struct[tidx] ||
						    db->type_val_to_struct[tidx]->attribute)
							continue;
						tv = (u16)(tidx + 1);
						eff = rz_effective_av_mask(db, sv, tv, cls_val, specified);
						d = clear_bit ? (eff & bit) : (~eff & bit);
						if (d) {
							if (chg_cnt < cap) { chg_buf[chg_cnt].sv = sv; chg_buf[chg_cnt].tv = tv; }
							else chg_ovf = true;
							chg_cnt++;
						} else {
							if (unchg_cnt < cap) { unchg_buf[unchg_cnt].sv = sv; unchg_buf[unchg_cnt].tv = tv; }
							else unchg_ovf = true;
							unchg_cnt++;
						}
					}
				}
			} else {
				u16 tv = (u16)tt->value;
				u32 eff = rz_effective_av_mask(db, sv, tv, cls_val, specified);
				u32 d = clear_bit ? (eff & bit) : (~eff & bit);

				if (d) {
					if (chg_cnt < cap) { chg_buf[chg_cnt].sv = sv; chg_buf[chg_cnt].tv = tv; }
					else chg_ovf = true;
					chg_cnt++;
				} else {
					if (unchg_cnt < cap) { unchg_buf[unchg_cnt].sv = sv; unchg_buf[unchg_cnt].tv = tv; }
					else unchg_ovf = true;
					unchg_cnt++;
				}
			}
		}
		if (!smap || !sn->next)
			break;
	}

	if (chg_cnt == 0) {
		handled = true;
		goto out;
	}
	if (!chg_ovf && chg_cnt <= unchg_cnt && (u32)g_delta_cnt + chg_cnt <= RZ_MAX_DELTA) {
		for (k = 0; k < chg_cnt; k++) {
			struct avtab_key dk = {
				.source_type = chg_buf[k].sv,
				.target_type = chg_buf[k].tv,
				.target_class = cls_val,
				.specified = specified,
			};
			rz_record_delta(&dk, bit);
		}
		handled = true;
	} else if (!unchg_ovf && g_exc_recs && (u32)g_exc_cnt + unchg_cnt <= RZ_MAX_EXC) {
		struct avtab_key ak = {
			.source_type = (u16)st->value,
			.target_type = (u16)tt->value,
			.target_class = cls_val,
			.specified = specified,
		};
		rz_record_delta(&ak, bit);
		for (k = 0; k < unchg_cnt; k++)
			rz_record_exc((u16)st->value, (u16)tt->value,
				      unchg_buf[k].sv, unchg_buf[k].tv,
				      cls_val, specified, bit);
		handled = true;
	}
out:
	kvfree(chg_buf);
	kvfree(unchg_buf);
	return handled;
}

static int rz_add_av_rule(struct policydb *db, const char *src,
  const char *tgt, const char *cls, const char *perm,
  u16 specified, bool clear_bit)
{
struct type_datum *st, *tt;
struct class_datum *cd;
struct perm_datum *pd;
struct avtab_key key;
struct avtab_node *node;
u32 bit;
int ret;

st = rz_symtab_search(&db->p_types, src);
if (!st) {
pr_info("rz_sepolicy: skip %s -> %s:%s (%s) src missing\n",
src, tgt, cls, perm ? perm : "*");
return 0;
}
if (strcmp(tgt, "self") == 0)
tt = st;
else
tt = rz_symtab_search(&db->p_types, tgt);
cd = rz_symtab_search(&db->p_classes, cls);
if (!tt || !cd) {
pr_info("rz_sepolicy: skip %s -> %s:%s (%s) missing\n",
src, tgt, cls, perm ? perm : "*");
return 0;
}
if (cd->permissions.nprim == 0)
return 0;

if (!perm) {
bit = (cd->permissions.nprim >= 32) ?
      ~0U : ((1U << cd->permissions.nprim) - 1U);
} else {
pd = rz_symtab_search(&cd->permissions, perm);
if (!pd && cd->comdatum)
pd = rz_symtab_search(&cd->comdatum->permissions, perm);
if (!pd || pd->value == 0 || pd->value > 32)
return 0;
bit = 1U << (pd->value - 1);
}

key.source_type = (u16)st->value;
key.target_type = (u16)tt->value;
key.target_class = (u16)cd->value;
key.specified = specified;

{
	bool both_concrete = (!st->attribute && !tt->attribute);
	u32 real_delta = bit;

	if (both_concrete) {
		u32 eff = rz_effective_av_mask(db, key.source_type, key.target_type,
						       key.target_class, key.specified);
		real_delta = clear_bit ? (eff & bit) : (~eff & bit);
		if (!real_delta)
			return 0;
	}

	node = rz_call_avtab_search_node(&db->te_avtab, &key);
	if (node) {
		u32 cur_val = READ_ONCE(node->datum.u.data);
		u32 nxt_val = clear_bit ? (cur_val & ~bit) : (cur_val | bit);
		bool expanded = false;

		if (!both_concrete)
			real_delta = clear_bit ? (cur_val & bit) : (~cur_val & bit);
		if (!both_concrete && real_delta)
			expanded = rz_try_record_attr_delta(db, st, tt, key.target_class,
							    key.specified, real_delta, clear_bit);
		WRITE_ONCE(node->datum.u.data, nxt_val);
		if (real_delta && !expanded)
			rz_record_delta(&key, real_delta);
		return 1;
	}

	{
		bool expanded = false;

		if (!both_concrete && real_delta)
			expanded = rz_try_record_attr_delta(db, st, tt, key.target_class,
							    key.specified, real_delta, clear_bit);
		ret = rz_avtab_insert_ordered(db, &key, clear_bit ? ~bit : bit);
		if (ret == -EFAULT)
			pr_err("rz_sepolicy: SELF-CHECK FAILED for %s -> %s:%s\n", src, tgt, cls);
		else if (ret > 0 && real_delta && !expanded)
			rz_record_delta(&key, real_delta);
		return ret;
	}
}
}

static int rz_add_allow_one(struct policydb *db, const char *src,
    const char *tgt, const char *cls, const char *perm)
{
return rz_add_av_rule(db, src, tgt, cls, perm, AVTAB_ALLOWED, false);
}

static int rz_add_trans_rule(struct policydb *db, const char *src,
     const char *tgt, const char *cls, const char *new_type)
{
struct type_datum *st, *tt, *nt;
struct class_datum *cd;
struct avtab_key key;
struct avtab_node *node;

st = rz_symtab_search(&db->p_types, src);
tt = (strcmp(tgt, "self") == 0) ? st : rz_symtab_search(&db->p_types, tgt);
cd = rz_symtab_search(&db->p_classes, cls);
nt = rz_symtab_search(&db->p_types, new_type);
if (!st || !tt || !cd || !nt)
return 0;

key.source_type = (u16)st->value;
key.target_type = (u16)tt->value;
key.target_class = (u16)cd->value;
key.specified = AVTAB_TRANSITION;

node = rz_call_avtab_search_node(&db->te_avtab, &key);
if (node) {
WRITE_ONCE(node->datum.u.data, (u32)nt->value);
return 1;
}
return rz_avtab_insert_ordered(db, &key, (u32)nt->value);
}

static int rz_set_permissive(struct policydb *db, const char *type_name)
{
struct type_datum *td = rz_symtab_search(&db->p_types, type_name);

if (!td || td->value == 0 || td->value > db->p_types.nprim)
return 0;
return rz_call_ebitmap_set_bit(&db->permissive_map, td->value - 1, 1) == 0 ? 1 : 0;
}

static int rz_apply_extra_file(struct policydb *db, const char *path)
{
struct file *f;
char *buf, *p, *line;
loff_t pos = 0;
ssize_t n;
int extra = 0;

if (!path || !path[0] || !p_filp_open || !p_filp_close || !p_kernel_read)
return 0;

f = rz_call_filp_open(path, O_RDONLY, 0);
if (IS_ERR(f))
return 0;

buf = vzalloc(RZ_MAX_RULES_FILE + 1);
if (!buf) {
rz_call_filp_close(f, NULL);
return -ENOMEM;
}

n = rz_call_kernel_read(f, buf, RZ_MAX_RULES_FILE, &pos);
rz_call_filp_close(f, NULL);
if (n <= 0) {
vfree(buf);
return 0;
}
if (n == RZ_MAX_RULES_FILE)
pr_warn("rz_sepolicy: extra rules file %s reached %d bytes limit (may truncate)\n",
path, RZ_MAX_RULES_FILE);
buf[n] = '\0';

p = buf;
while ((line = strsep(&p, "\n")) != NULL) {
char *toks[5];
int tc = 0;
char *q = strim(line);

if (!q[0] || q[0] == '#')
continue;

while (tc < 5) {
char *t;
q = skip_spaces(q);
if (!q[0])
break;
t = q;
while (q[0] && q[0] != ' ' && q[0] != '\t')
q++;
if (q[0])
*q++ = '\0';
toks[tc++] = t;
}

if (tc >= 2 && strcmp(toks[0], "type") == 0) {
const char *a1 = (tc >= 3) ? toks[2] : NULL;
const char *a2 = (tc >= 4) ? toks[3] : NULL;
if (rz_add_type(db, toks[1], a1, a2) == 0)
extra++;
} else if (tc >= 3 && strcmp(toks[0], "typeattribute") == 0) {
if (rz_add_type_attr(db, toks[1], toks[2]) == 0)
extra++;
} else if (tc >= 2 && strcmp(toks[0], "permissive") == 0) {
extra += rz_set_permissive(db, toks[1]);
} else if (tc == 5 && strcmp(toks[0], "type_transition") == 0) {
int r = rz_add_trans_rule(db, toks[1], toks[2], toks[3], toks[4]);
if (r < 0) {
vfree(buf);
return r;
}
if (r > 0)
extra++;
} else if (tc == 5 && (strcmp(toks[0], "allow") == 0 ||
       strcmp(toks[0], "auditallow") == 0 ||
       strcmp(toks[0], "dontaudit") == 0)) {
const char *perm = (strcmp(toks[4], "*") == 0) ? NULL : toks[4];
u16 spec = AVTAB_ALLOWED;
bool clr = false;
int r;

if (strcmp(toks[0], "auditallow") == 0) {
spec = AVTAB_AUDITALLOW;
} else if (strcmp(toks[0], "dontaudit") == 0) {
spec = AVTAB_AUDITDENY;
clr = true;
}
r = rz_add_av_rule(db, toks[1], toks[2], toks[3], perm, spec, clr);
if (r < 0) {
vfree(buf);
return r;
}
if (r > 0)
extra++;
}
}

vfree(buf);
pr_info("rz_sepolicy: extra rules from %s applied=%d\n", path, extra);
return extra;
}

struct rz_rule {
const char *src;
const char *tgt;
const char *cls;
const char *perm;
};

static const struct rz_rule rz_rules[] = {
/* --- 1. shell -> rs_core 最小切换桥（不污染普通 adb shell） --- */
{ "shell", "shell",   "process", "setexec" },
{ "shell", "shell",   "process", "setcurrent" },
{ "shell", "rs_core", "process", "transition" },
{ "shell", "rs_core", "process", "dyntransition" },
{ "shell", "rs_core", "process", "siginh" },
{ "shell", "rs_core", "process", "rlimitinh" },
{ "shell", "rs_core", "process", "noatsecure" },
{ "shell", "rs_core", "process", "sigchld" },
{ "shell", "rs_core", "process", "signal" },
{ "shell", "rs_core", "process", "sigkill" },
{ "shell", "rs_core", "fd",      "use" },
{ "shell", "rs_core", "fifo_file",          NULL },
{ "shell", "rs_core", "unix_stream_socket", NULL },
{ "shell", "rs_core", "unix_dgram_socket",  NULL },

/* --- 1b. 其他可能 RootShell 域 (su / kernel / init) -> rs_core 切换桥 --- */
{ "su", "su",       "process", "setexec" },
{ "su", "su",       "process", "setcurrent" },
{ "su", "rs_core",  "process", "transition" },
{ "su", "rs_core",  "process", "dyntransition" },
{ "su", "rs_core",  "process", "siginh" },
{ "su", "rs_core",  "process", "rlimitinh" },
{ "su", "rs_core",  "process", "noatsecure" },
{ "su", "rs_core",  "process", "sigchld" },
{ "su", "rs_core",  "process", "signal" },
{ "su", "rs_core",  "process", "sigkill" },
{ "su", "rs_core",  "fd",      "use" },
{ "su", "rs_core",  "fifo_file",          NULL },
{ "su", "rs_core",  "unix_stream_socket", NULL },
{ "su", "rs_core",  "unix_dgram_socket",  NULL },
{ "rs_core", "su",  "fd",                 "use" },
{ "rs_core", "su",  "fifo_file",          NULL },
{ "rs_core", "su",  "unix_stream_socket", NULL },
{ "rs_core", "su",  "unix_dgram_socket",  NULL },
{ "rs_core", "su",  "process",            "sigchld" },
{ "kernel", "kernel",  "process", "setexec" },
{ "kernel", "kernel",  "process", "setcurrent" },
{ "kernel", "rs_core", "process", "transition" },
{ "kernel", "rs_core", "process", "dyntransition" },
{ "kernel", "rs_core", "process", "siginh" },
{ "kernel", "rs_core", "process", "rlimitinh" },
{ "kernel", "rs_core", "process", "noatsecure" },
{ "kernel", "rs_core", "process", "sigchld" },
{ "kernel", "rs_core", "process", "signal" },
{ "kernel", "rs_core", "process", "sigkill" },
{ "kernel", "rs_core", "fd",      "use" },
{ "kernel", "rs_core", "fifo_file",          NULL },
{ "kernel", "rs_core", "unix_stream_socket", NULL },
{ "kernel", "rs_core", "unix_dgram_socket",  NULL },
{ "rs_core", "kernel", "fd",                 "use" },
{ "rs_core", "kernel", "fifo_file",          NULL },
{ "rs_core", "kernel", "unix_stream_socket", NULL },
{ "rs_core", "kernel", "unix_dgram_socket",  NULL },
{ "rs_core", "kernel", "process",            "sigchld" },
{ "init", "init",      "process", "setexec" },
{ "init", "init",      "process", "setcurrent" },
{ "init", "rs_core",   "process", "transition" },
{ "init", "rs_core",   "process", "dyntransition" },
{ "init", "rs_core",   "process", "siginh" },
{ "init", "rs_core",   "process", "rlimitinh" },
{ "init", "rs_core",   "process", "noatsecure" },
{ "init", "rs_core",   "process", "sigchld" },
{ "init", "rs_core",   "process", "signal" },
{ "init", "rs_core",   "process", "sigkill" },
{ "init", "rs_core",   "fd",      "use" },
{ "init", "rs_core",   "fifo_file",          NULL },
{ "rs_core", "init",   "fd",                 "use" },
{ "rs_core", "init",   "fifo_file",          NULL },
{ "rs_core", "init",   "process",            "sigchld" },

/* --- 2. 专属高兼容守护域 rs_core（类 KernelSU u:r:ksu:s0，保持 Enforcing=1） --- */
{ "rs_core", "rs_core",                "process",            NULL },
{ "rs_core", "rs_core",                "capability",         NULL },
{ "rs_core", "rs_core",                "capability2",        NULL },
{ "rs_core", "rs_core",                "tcp_socket",         NULL },
{ "rs_core", "rs_core",                "udp_socket",         NULL },
{ "rs_core", "rs_core",                "rawip_socket",       NULL },
{ "rs_core", "rs_core",                "unix_stream_socket", NULL },
{ "rs_core", "rs_core",                "unix_dgram_socket",  NULL },
{ "rs_core", "rs_core",                "netlink_route_socket", NULL },
{ "rs_core", "rs_core",                "netlink_kobject_uevent_socket", NULL },
{ "rs_core", "rs_core",                "netlink_selinux_socket", NULL },
{ "rs_core", "rs_core",                "memfd_file",         NULL },
{ "rs_core", "rs_core",                "fifo_file",          NULL },
{ "rs_core", "domain",                 "process",            NULL },
{ "rs_core", "domain",                 "process2",           NULL },
{ "rs_core", "domain",                 "fd",                 "use" },
{ "rs_core", "domain",                 "binder",             NULL },
{ "rs_core", "domain",                 "unix_stream_socket", NULL },
{ "rs_core", "domain",                 "unix_dgram_socket",  NULL },
{ "rs_core", "domain",                 "fifo_file",          NULL },
{ "rs_core", "domain",                 "memfd_file",         NULL },
{ "rs_core", "domain",                 "dir",                NULL },
{ "rs_core", "domain",                 "file",               NULL },
{ "rs_core", "domain",                 "lnk_file",           NULL },
{ "rs_core", "shell",                  "fd",                 "use" },
{ "rs_core", "shell",                  "fifo_file",          NULL },
{ "rs_core", "shell",                  "unix_stream_socket", NULL },
{ "rs_core", "shell",                  "unix_dgram_socket",  NULL },
{ "rs_core", "shell",                  "process",            "sigchld" },
{ "rs_core", "shell_exec",             "file",               "entrypoint" },
{ "rs_core", "exec_type",              "file",               "entrypoint" },
{ "rs_core", "toolbox_exec",           "file",               "entrypoint" },
{ "rs_core", "system_file",            "file",               "entrypoint" },
{ "rs_core", "adb_data_file",          "file",               "entrypoint" },
{ "rs_core", "shell_data_file",        "file",               "entrypoint" },
{ "rs_core", "file_type",              "dir",                NULL },
{ "rs_core", "file_type",              "file",               NULL },
{ "rs_core", "file_type",              "lnk_file",           NULL },
{ "rs_core", "file_type",              "sock_file",          NULL },
{ "rs_core", "file_type",              "fifo_file",          NULL },
{ "rs_core", "dev_type",               "dir",                NULL },
{ "rs_core", "dev_type",               "file",               NULL },
{ "rs_core", "dev_type",               "lnk_file",           NULL },
{ "rs_core", "dev_type",               "sock_file",          NULL },
{ "rs_core", "dev_type",               "fifo_file",          NULL },
{ "rs_core", "dev_type",               "chr_file",           NULL },
{ "rs_core", "devpts",                 "chr_file",           NULL },
{ "rs_core", "dev_type",               "blk_file",           NULL },
{ "rs_core", "fs_type",                "dir",                NULL },
{ "rs_core", "fs_type",                "file",               NULL },
{ "rs_core", "fs_type",                "lnk_file",           NULL },
{ "rs_core", "fs_type",                "filesystem",         NULL },
{ "rs_core", "proc_type",              "dir",                NULL },
{ "rs_core", "proc_type",              "file",               NULL },
{ "rs_core", "proc_type",              "lnk_file",           NULL },
{ "rs_core", "sysfs_type",             "dir",                NULL },
{ "rs_core", "sysfs_type",             "file",               NULL },
{ "rs_core", "sysfs_type",             "lnk_file",           NULL },
{ "rs_core", "cgroup",                 "dir",                NULL },
{ "rs_core", "cgroup",                 "file",               NULL },
{ "rs_core", "cgroup",                 "lnk_file",           NULL },
{ "rs_core", "selinuxfs",              "dir",                NULL },
{ "rs_core", "selinuxfs",              "file",               NULL },
{ "rs_core", "kernel",                 "security",           "compute_av" },
{ "rs_core", "kernel",                 "security",           "check_context" },
{ "rs_core", "kernel",                 "security",           "compute_create" },
{ "rs_core", "kernel",                 "security",           "compute_member" },
{ "rs_core", "kernel",                 "security",           "compute_relabel" },
{ "rs_core", "kernel",                 "security",           "compute_user" },
{ "rs_core", "kernel",                 "security",           "validate_trans" },
{ "rs_core", "property_type",          "property_service",   "set" },
{ "rs_core", "property_type",          "file",               "read" },
{ "rs_core", "property_type",          "file",               "open" },
{ "rs_core", "property_type",          "file",               "getattr" },
{ "rs_core", "property_type",          "file",               "map" },
{ "rs_core", "service_manager_type",   "service_manager",    NULL },
{ "rs_core", "hwservice_manager_type", "hwservice_manager",  NULL },
{ "rs_core", "vndservice_manager_type","service_manager",    NULL },
{ "rs_core", "tmpfs",                  "dir",                NULL },
{ "rs_core", "tmpfs",                  "file",               NULL },
{ "rs_core", "tmpfs",                  "lnk_file",           NULL },
{ "rs_core", "tmpfs",                  "sock_file",          NULL },
{ "rs_core", "keystore_data_file",     "dir",                NULL },
{ "rs_core", "keystore_data_file",     "file",               NULL },
{ "rs_core", "keystore_data_file",     "sock_file",          NULL },
{ "rs_core", "keystore_data_file",     "lnk_file",           NULL },
{ "rs_core", "adb_data_file",          "dir",                NULL },
{ "rs_core", "adb_data_file",          "file",               NULL },
{ "rs_core", "adb_data_file",          "sock_file",          NULL },
{ "rs_core", "adb_data_file",          "lnk_file",           NULL },

/* --- 3. 系统域 <-> rs_core / NyaZygisk 基础通信规则 --- */
{ "domain",        "rs_core",            "fd",                 "use" },
{ "domain",        "rs_core",            "binder",             "call" },
{ "domain",        "rs_core",            "binder",             "transfer" },
{ "domain",        "rs_core",            "unix_stream_socket", "connectto" },
{ "domain",        "rs_core",            "fifo_file",          NULL },
{ "zygote",        "rs_core",            "unix_stream_socket", NULL },
{ "zygote",        "rs_core",            "unix_dgram_socket",  NULL },
{ "zygote",        "rs_core",            "memfd_file",         NULL },
{ "zygote",        "rs_core",            "dir",                "search" },
{ "zygote",        "rs_core",            "file",               "read" },
{ "zygote",        "rs_core",            "lnk_file",           "read" },
{ "system_server", "rs_core",            "unix_stream_socket", NULL },
{ "system_server", "rs_core",            "unix_dgram_socket",  NULL },
{ "system_server", "rs_core",            "memfd_file",         NULL },
{ "system_server", "rs_core",            "binder",             NULL },
{ "artd",          "rs_core",            "unix_stream_socket", NULL },
{ "artd",          "rs_core",            "memfd_file",         NULL },
{ "installd",      "rs_core",            "unix_stream_socket", NULL },
{ "installd",      "rs_core",            "memfd_file",         NULL },
{ "init",          "rs_core",            "unix_stream_socket", NULL },
{ "init",          "rs_core",            "unix_dgram_socket",  NULL },
{ "keystore",      "rs_core",            "unix_stream_socket", NULL },
{ "keystore",      "rs_core",            "unix_dgram_socket",  NULL },
{ "keystore",      "rs_core",            "binder",             NULL },

/* --- 3b. rs_core 联网与 netd/fwmarkd 通信（Enforcing 下终端联网必需） --- */
{ "rs_core", "rs_core",    "icmp_socket",            NULL },
{ "rs_core", "rs_core",    "packet_socket",          NULL },
{ "rs_core", "rs_core",    "netlink_socket",         NULL },
{ "rs_core", "rs_core",    "netlink_generic_socket", NULL },
{ "rs_core", "port_type",  "tcp_socket",             "name_connect" },
{ "rs_core", "port_type",  "tcp_socket",             "name_bind" },
{ "rs_core", "port_type",  "udp_socket",             "name_bind" },
{ "rs_core", "node_type",  "tcp_socket",             "node_bind" },
{ "rs_core", "node_type",  "udp_socket",             "node_bind" },
{ "rs_core", "node_type",  "rawip_socket",           "node_bind" },
{ "rs_core", "node_type",  "icmp_socket",            "node_bind" },
{ "rs_core", "netif_type", "tcp_socket",             NULL },
{ "rs_core", "netif_type", "udp_socket",             NULL },
{ "rs_core", "netif_type", "rawip_socket",           NULL },
{ "rs_core", "netif_type", "icmp_socket",            NULL },
{ "netd",    "rs_core",    "tcp_socket",             NULL },
{ "netd",    "rs_core",    "udp_socket",             NULL },
{ "netd",    "rs_core",    "rawip_socket",           NULL },
{ "netd",    "rs_core",    "icmp_socket",            NULL },
{ "netd",    "rs_core",    "unix_stream_socket",     NULL },
{ "netd",    "rs_core",    "unix_dgram_socket",      NULL },

/* --- 4. Zygote / SystemServer / Artd / Installd / Init / Keystore 运行 NyaZygisk 所需固定权限 --- */
{ "zygote",        "zygote",             "unix_stream_socket", "connectto" },
{ "system_server", "zygote",             "unix_stream_socket", "connectto" },
{ "zygote",        "zygisk_file",        "sock_file",          "read" },
{ "zygote",        "zygisk_file",        "sock_file",          "write" },
{ "zygote",        "unlabeled",          "file",               "read" },
{ "zygote",        "unlabeled",          "file",               "open" },
{ "zygote",        "zygote",             "capability",         "sys_chroot" },
{ "zygote",        "zygote",             "process",            "execmem" },
{ "zygote",        "adb_data_file",      "dir",                NULL },
{ "zygote",        "adb_data_file",      "file",               NULL },
{ "zygote",        "adb_data_file",      "lnk_file",           NULL },
{ "zygote",        "proc",               "file",               "read" },
{ "zygote",        "proc",               "file",               "open" },
{ "zygote",        "tmpfs",              "file",               NULL },
{ "zygote",        "appdomain_tmpfs",    "file",               NULL },
{ "zygote",        "system_lib_file",    "file",               "execmod" },
{ "system_server", "system_server",      "process",            "execmem" },
{ "system_server", "system_server",      "memfd_file",         NULL },
{ "system_server", "system_server_tmpfs","file",               NULL },
{ "system_server", "tmpfs",              "file",               NULL },
{ "system_server", "adb_data_file",      "dir",                "search" },
{ "system_server", "adb_data_file",      "dir",                "read" },
{ "system_server", "adb_data_file",      "dir",                "open" },
{ "system_server", "adb_data_file",      "dir",                "getattr" },
{ "system_server", "adb_data_file",      "file",               "read" },
{ "system_server", "adb_data_file",      "file",               "open" },
{ "system_server", "adb_data_file",      "file",               "getattr" },
{ "system_server", "adb_data_file",      "file",               "map" },
{ "system_server", "serial_service",     "service_manager",    "find" },
{ "init",          "init",               "unix_dgram_socket",  "sendto" },
{ "init",          "system_lib_file",    "file",               "read" },
{ "init",          "system_lib_file",    "file",               "open" },
{ "init",          "system_lib_file",    "file",               "getattr" },
{ "init",          "system_lib_file",    "file",               "map" },
{ "init",          "system_lib_file",    "file",               "execute" },
{ "artd",          "zygote",             "unix_stream_socket", "connectto" },
{ "artd",          "tmpfs",              "file",               NULL },
{ "artd",          "system_file",        "file",               "read" },
{ "artd",          "system_file",        "file",               "open" },
{ "artd",          "system_file",        "file",               "getattr" },
{ "artd",          "system_file",        "file",               "map" },
{ "artd",          "system_file",        "file",               "execute" },
{ "artd",          "adb_data_file",      "dir",                "search" },
{ "artd",          "adb_data_file",      "file",               "read" },
{ "artd",          "adb_data_file",      "file",               "open" },
{ "artd",          "adb_data_file",      "file",               "getattr" },
{ "artd",          "artd",               "process",            "execmem" },
{ "artd",          "dex2oat",            "process2",           "nosuid_transition" },
{ "installd",      "zygote",             "unix_stream_socket", "connectto" },
{ "installd",      "tmpfs",              "file",               NULL },
{ "installd",      "system_file",        "file",               "read" },
{ "installd",      "system_file",        "file",               "open" },
{ "installd",      "system_file",        "file",               "getattr" },
{ "installd",      "system_file",        "file",               "map" },
{ "installd",      "system_file",        "file",               "execute" },
{ "installd",      "adb_data_file",      "dir",                "search" },
{ "installd",      "adb_data_file",      "file",               "read" },
{ "installd",      "adb_data_file",      "file",               "open" },
{ "installd",      "adb_data_file",      "file",               "getattr" },
{ "installd",      "installd",           "process",            "execmem" },
{ "installd",      "dex2oat",            "process2",           "nosuid_transition" },
{ "keystore",      "adb_data_file",      "dir",                "search" },
{ "keystore",      "adb_data_file",      "file",               "read" },
{ "keystore",      "adb_data_file",      "file",               "open" },
{ "keystore",      "adb_data_file",      "file",               "getattr" },
{ "keystore",      "hal_keymint_service","service_manager",    "find" },
};

static const struct rz_rule rz_dontaudit_rules[] = {
{ "domain", "rs_core", "dir",      NULL },
{ "domain", "rs_core", "file",     NULL },
{ "domain", "rs_core", "lnk_file", NULL },
};

static void rz_flush_avc(struct selinux_policy *pol)
{
u32 seqno = pol->latest_granting;
rz_call_avc_ss_reset(seqno);
}

static int __init rz_sepolicy_init(void)
{
struct selinux_policy *pol;
struct policydb *db;
struct type_datum *td;
int i, ret = 0, applied = 0, extra = 0;
bool modified = false, is_fresh = false;
g_constraints_updated = 0;

ret = rz_resolve_symbols();
if (ret)
return ret;

rz_delta_init();

mutex_lock(&p_selinux_state->policy_mutex);
pol = rcu_dereference_protected(p_selinux_state->policy,
lockdep_is_held(&p_selinux_state->policy_mutex));
if (!pol) {
mutex_unlock(&p_selinux_state->policy_mutex);
rz_delta_free();
return -ENODEV;
}
db = &pol->policydb;

is_fresh = (rz_symtab_search(&db->p_types, "rs_core") == NULL);

ret = rz_add_type_ex(db, "zygisk_file", "file_type", "mlstrustedobject", false);
if (ret)
goto out_unlock;
modified = true;
td = rz_symtab_search(&db->p_types, "zygisk_file");
g_zygisk_file_val = td ? (u16)td->value : 0;

ret = rz_add_type_ex(db, "rs_core", "domain", "mlstrustedsubject", true);
if (ret)
goto out_unlock;
rz_add_type_attr(db, "rs_core", "mlstrustedobject");
td = rz_symtab_search(&db->p_types, "rs_core");
g_rs_core_val = td ? (u16)td->value : 0;

for (i = 0; i < ARRAY_SIZE(rz_rules); i++) {
ret = rz_add_allow_one(db, rz_rules[i].src, rz_rules[i].tgt,
       rz_rules[i].cls, rz_rules[i].perm);
if (ret < 0)
goto out_unlock;
if (ret > 0)
applied++;
}

for (i = 0; i < ARRAY_SIZE(rz_dontaudit_rules); i++) {
ret = rz_add_av_rule(db, rz_dontaudit_rules[i].src,
     rz_dontaudit_rules[i].tgt,
     rz_dontaudit_rules[i].cls,
     rz_dontaudit_rules[i].perm,
     AVTAB_AUDITDENY, true);
if (ret < 0)
goto out_unlock;
if (ret > 0)
applied++;
}

if (rules_file && rules_file[0]) {
extra = rz_apply_extra_file(db, rules_file);
if (extra < 0) {
ret = extra;
goto out_unlock;
}
}

rz_flush_delta_file(db, is_fresh);
ret = 0;
out_unlock:
if (modified)
rz_flush_avc(pol);
mutex_unlock(&p_selinux_state->policy_mutex);
rz_delta_free();

if (ret == 0)
pr_info("rz_sepolicy: done! base=%d extra=%d cstr=%d fresh=%d enforcing=%d\n",
applied, extra, g_constraints_updated, is_fresh ? 1 : 0,
p_selinux_state->enforcing);
else
pr_err("rz_sepolicy: aborted with ret=%d (applied=%d)\n", ret, applied);
return ret;
}

static void __exit rz_sepolicy_exit(void)
{
pr_info("rz_sepolicy: unloaded\n");
}

module_init(rz_sepolicy_init);
module_exit(rz_sepolicy_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("rz-port");
MODULE_DESCRIPTION("Silent GKI 5.10-6.18 policydb patcher with rs_core domain & rules_file");
