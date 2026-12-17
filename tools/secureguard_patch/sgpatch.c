// SPDX-License-Identifier: GPL-2.0
/*
 * sgpatch — neutralise OPPO/OnePlus secureguard exec handlers in place.
 *
 * Patch every guard handler that resolves: the exec check (called from the
 * kretprobe/tracepoint path) and, for Scope B, the credential pair's post
 * handler (called from the sys_enter/sys_exit tracepoints):
 *
 *   do_execveat_common_entry_handler   6.6+ `_new` — the check and its userspace report
 *   oplus_exe_block_ret_handler        5.10/6.1  — the block decision and the SIGKILL
 *   oplus_root_check_post_handler      all three — the credential pair's type-0 report and
 *                                      SIGKILL (Scope B: keeps an app-uid `su` from tripping
 *                                      the daemon's anti-root reboot on a locked unit)
 *   oplus_root_check_succ_upload       6.18 `_new` — the shared new-generation credential
 *                                      upload (set*id kprobes and the syscall kretprobes)
 *   report_security_event              6.18 `_new` — the harden/exec security-event report
 *
 * Symbols resolve through kprobes by name (module symbols are in kallsyms with
 * CONFIG_KALLSYMS_ALL), never through /proc/kallsyms or sysfs. Each entry must be
 * `paciasp`, `bti c`, or the SCS prologue unless force=1; the first three
 * instructions become `bti c; mov x0, #0; ret` through a writable vmap alias, and
 * the saved words are restored on unload. The leading `bti c` is a landing pad on
 * CONFIG_ARM64_BTI_KERNEL=y (a hint/NOP otherwise); the KCFI type hash at
 * entry-4 is not touched.
 *
 * symbol=  comma-separated override list; entries that do not resolve or do not
 *          look like a function entry are skipped, and the load fails only when
 *          nothing at all was patched.
 * force=1  patch even when the entry is not a recognised prologue.
 * mkp_unprotect=0  (5.10/6.1) do not destroy the MKP handle over a target page first. On an
 *          MKP unit the write then hits the stage-2 block; platforms without
 *          mkp take the unchanged path either way.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/rbtree.h>
#include <linux/version.h>
#include <asm/cacheflush.h>
#include <linux/arm-smccc.h>

/*
 * The MKP unprotect uses mkp.ko's rbtree layout and the DESTROY_HANDLE HVC
 * (func 33) its wrapper issues.
 * The 5.10 and 6.1 distributions carry the same layout (verified on the 5.10.246
 * MT6789 CPH2481 and the 6.1 Neo7/POCO mkp.ko: same symbols, node offsets
 * 0x18/0x20/0x28, destroy ABI and policy table). Compile it only for those two
 * KMIs; the other KMIs omit the parameter too, so the loader's capability probe
 * skips those assets on an MKP unit instead of running an unverified layout
 * against a different service.
 */
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0) && \
     LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)) || \
    (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
     LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0))
#define SG_MKP_UNPROTECT 1
#endif

#define MAX_TARGETS 8

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
/* 6.18 `_new` adds live credential reports behind oplus_root_check_succ_upload
 * and the harden/exec security-event reporter; keep the older names too so one
 * source list still covers the shared `_new` symbols. */
static char *symbol =
	"do_execveat_common_entry_handler,oplus_exe_block_ret_handler,"
	"oplus_root_check_post_handler,oplus_root_check_succ_upload,"
	"report_security_event";
#else
static char *symbol =
	"do_execveat_common_entry_handler,oplus_exe_block_ret_handler,"
	"oplus_root_check_post_handler";
#endif
module_param(symbol, charp, 0444);
MODULE_PARM_DESC(symbol, "Comma-separated guard handlers to neutralise");

static bool force;
module_param(force, bool, 0444);
MODULE_PARM_DESC(force, "Patch even when the entry is not paciasp");

#ifdef SG_MKP_UNPROTECT
/*
 * On a MediaTek MKP unit a module's .text is read-only in stage 2, so the vmap
 * write below faults (the platform block). mkp.ko keeps one handle per protected
 * physical range in its own rbtree; the service refuses an RW upgrade but accepts
 * DESTROY_HANDLE (what the kernel itself does at module load/free), which resets
 * the range to the default mapping (RW, executable). Destroy the covering handle
 * first, then write. If the destroy does not return 0 the target is skipped: the
 * write would panic the phone. Non-MKP units have no mkp module and take the
 * unchanged path.
 *
 * A well-formed walk that finds no handle covering the page means the page is
 * not MKP-protected: the service never initialised (an mkp.ko whose HVC setup
 * failed logs "No mkp service" and leaves an empty rbtree), or the policy does
 * not cover modules. Write the page directly and log the state; an unresolvable
 * or malformed tree still refuses.
 */
static bool mkp_unprotect = true;
module_param(mkp_unprotect, bool, 0444);
MODULE_PARM_DESC(mkp_unprotect, "Destroy the MKP handle over a target page before writing");

#define MKP_POLICY_DRV		1
#define MKP_NODE_ADDR_OFF	0x18
#define MKP_NODE_SIZE_OFF	0x20
#define MKP_NODE_HANDLE_OFF	0x28
#define MKP_HVC_DESTROY_HANDLE	33

/*
 * The DESTROY_HANDLE HVC exactly as mkp.ko's own wrapper issues it:
 * id = 0x82000000 | (policy & 0x1f) << 11 | 33, x1 = handle, x2..x7 = 0,
 * success iff the returned x0 is 0. Issued directly through the kernel's
 * exported __arm_smccc_hvc rather than by calling mkp.ko's wrapper through a
 * function pointer: under 5.10 CLANG CFI an indirect call must target a
 * __cfi_jt trampoline, and a kprobe-resolved function address is not one.
 */
static int mkp_destroy_handle_hvc(uint32_t policy, uint32_t handle)
{
	struct arm_smccc_res res;
	unsigned long id = 0x82000000UL |
			   (((unsigned long)policy & 0x1f) << 11) |
			   MKP_HVC_DESTROY_HANDLE;

	arm_smccc_hvc(id, handle, 0, 0, 0, 0, 0, 0, &res);
	return res.a0 ? -1 : 0;
}

struct mkp_done_range {
	unsigned long addr;
	unsigned long size;
};

static struct mkp_done_range mkp_done[MAX_TARGETS];
static int nr_mkp_done;
#endif /* SG_MKP_UNPROTECT */


#define PACIASP   0xd503233fu
#define SG_BTI_C  0xd503245fu
#define MOV_X0_0  0xd2800000u
#define RET       0xd65f03c0u

struct target {
	unsigned long addr;
	u32 saved[3];
};

static struct target targets[MAX_TARGETS];
static int nr_targets;

/*
 * A function compiled with -fsanitize=shadow-call-stack (CONFIG_SHADOW_CALL_STACK)
 * opens with `str x30, [x18, #imm]` (pre/post-index forms). The kernel's module
 * alternatives apply it over the paciasp the file carries, so the runtime entry may
 * be this store. It is safe to replace: the shadow slot is per-function and only
 * read by the function's own epilogue, which our early return skips.
 */
static bool is_scs_store(u32 insn)
{
	return (insn >> 22) == 0x3e0 &&		/* str x?, [x?, #imm] 64-bit */
	       ((insn >> 5) & 0x1f) == 18 &&	/* Rn = x18 (the SCS base) */
	       (insn & 0x1f) == 30;		/* Rt = x30 (the return address) */
}

static int resolve_one(const char *name, unsigned long *addr)
{
	struct kprobe kp = {
		.symbol_name = name,
	};
	int ret = register_kprobe(&kp);

	if (ret)
		return ret;
	*addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return 0;
}

#ifdef SG_MKP_UNPROTECT
static bool sg_ptr_ok(const void *p)
{
	return (unsigned long)p >= 0xffff000000000000ULL;
}

static struct module *sg_find_module(const char *name)
{
	struct module *m = THIS_MODULE;

	do {
		if (sg_ptr_ok(m) && m->state != MODULE_STATE_UNFORMED &&
		    !strcmp(m->name, name))
			return m;
		m = list_next_entry(m, list);
		if (!sg_ptr_ok(m))
			return NULL;
	} while (m != THIS_MODULE);
	return NULL;
}

static unsigned long sg_module_symbol(struct module *m, const char *name)
{
	const struct mod_kallsyms *ks = &m->core_kallsyms;
	unsigned int i;

	if (!sg_ptr_ok(ks->symtab) || !sg_ptr_ok(ks->strtab) ||
	    ks->num_symtab == 0 || ks->num_symtab > 5000)
		return 0;
	for (i = 0; i < ks->num_symtab; i++) {
		const Elf_Sym *s = &ks->symtab[i];

		if (!s->st_name || s->st_shndx == SHN_UNDEF)
			continue;
		if (!strcmp(ks->strtab + s->st_name, name))
			return (unsigned long)s->st_value;
	}
	return 0;
}

static u32 mkp_policy_ctrl(struct module *mkp, bool *ok)
{
	unsigned long pc = sg_module_symbol(mkp, "policy_ctrl");

	*ok = false;
	if (!pc || !sg_ptr_ok((void *)pc))
		return 0;
	*ok = true;
	return READ_ONCE(*(u32 *)pc);
}

static int mkp_unprotect_page(unsigned long addr)
{
	struct module *mkp;
	struct rb_node *root, *n;
	struct page *page;
	unsigned long rb, ipa;
	unsigned long a = 0, sz = 0;
	uint32_t handle = 0;
	unsigned int depth = 0;
	bool pc_ok;
	u32 pc_val;
	int i, found = 0, ret;

	mkp = sg_find_module("mkp");
	if (!mkp)
		return 0;

	page = vmalloc_to_page((void *)addr);
	if (!page)
		return -EINVAL;
	ipa = page_to_phys(page) + offset_in_page(addr);

	for (i = 0; i < nr_mkp_done; i++)
		if (ipa >= mkp_done[i].addr &&
		    ipa < mkp_done[i].addr + mkp_done[i].size)
			return 0;

	rb = sg_module_symbol(mkp, "mkp_rbtree");
	if (!rb || !sg_ptr_ok((void *)rb)) {
		pr_err("sgpatch: mkp_rbtree not resolvable; refusing to write\n");
		return -ENOENT;
	}
	root = ((struct rb_root *)rb)->rb_node;
	n = root;
	while (n) {
		if (!sg_ptr_ok(n) || depth >= 128) {
			pr_err("sgpatch: mkp rbtree walk %s (node %px, depth %u); refusing to write\n",
			       sg_ptr_ok(n) ? "exceeded" : "hit an invalid node", n, depth);
			return -ENOENT;
		}
		depth++;
		a = *(unsigned long *)((char *)n + MKP_NODE_ADDR_OFF);
		sz = *(unsigned long *)((char *)n + MKP_NODE_SIZE_OFF);
		if (a && sz && ipa >= a && ipa < a + sz) {
			handle = *(u32 *)((char *)n + MKP_NODE_HANDLE_OFF);
			found = 1;
			break;
		}
		n = (ipa < a) ? n->rb_left : n->rb_right;
	}
	if (!found) {
		pc_val = mkp_policy_ctrl(mkp, &pc_ok);
		if (pc_ok)
			pr_info("sgpatch: mkp: no handle covers %px (ipa %pa; depth=%u, %s, policy_ctrl=%#x); writing without unprotect\n",
				(void *)addr, &ipa, depth,
				root ? "tree non-empty" : "rbtree empty", pc_val);
		else
			pr_info("sgpatch: mkp: no handle covers %px (ipa %pa; depth=%u, %s); writing without unprotect\n",
				(void *)addr, &ipa, depth,
				root ? "tree non-empty" : "rbtree empty");
		return 0;
	}

	ret = mkp_destroy_handle_hvc(MKP_POLICY_DRV, handle);
	if (ret) {
		pr_err("sgpatch: mkp destroy(handle %#x) returned %d; refusing to write\n",
		       handle, ret);
		return ret;
	}
	if (nr_mkp_done < ARRAY_SIZE(mkp_done)) {
		mkp_done[nr_mkp_done].addr = a;
		mkp_done[nr_mkp_done].size = sz;
		nr_mkp_done++;
	}
	pr_info("sgpatch: mkp handle %#x over %px destroyed (range %#lx+%#lx)\n",
		handle, (void *)addr, a, sz);
	return 0;
}

#endif /* SG_MKP_UNPROTECT */

static int patch_words(unsigned long addr, const u32 *words, size_t count)
{
	struct page *page;
	void *alias;
	size_t bytes = count * sizeof(u32);

	page = vmalloc_to_page((void *)addr);
	if (!page)
		return -EINVAL;
	alias = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (!alias)
		return -ENOMEM;
	memcpy((u8 *)alias + offset_in_page(addr), words, bytes);
	vunmap(alias);
	flush_icache_range(addr, addr + bytes);
	return 0;
}

static int patch_one(const char *name)
{
	const u32 patch[3] = { SG_BTI_C, MOV_X0_0, RET };
	unsigned long addr;
	u32 entry, next, third;
	int ret;

	ret = resolve_one(name, &addr);
	if (ret) {
		pr_info("sgpatch: %s: not present (%d), skipped\n", name, ret);
		return ret;
	}
	entry = READ_ONCE(*(u32 *)addr);
	next = READ_ONCE(*((u32 *)addr + 1));
	third = READ_ONCE(*((u32 *)addr + 2));
	if (entry != PACIASP && entry != SG_BTI_C && !is_scs_store(entry) && !force) {
		pr_info("sgpatch: %s at %px: entry %08x is not a recognised prologue, skipped\n",
			name, (void *)addr, entry);
		return -EINVAL;
	}
#ifdef SG_MKP_UNPROTECT
	if (mkp_unprotect) {
		ret = mkp_unprotect_page(addr);
		if (ret) {
			pr_err("sgpatch: %s: MKP unprotect failed (%d); skipped\n", name, ret);
			return ret;
		}
	}
#endif /* SG_MKP_UNPROTECT */
	ret = patch_words(addr, patch, ARRAY_SIZE(patch));
	if (ret) {
		pr_err("sgpatch: %s: write failed: %d\n", name, ret);
		return ret;
	}
	targets[nr_targets].addr = addr;
	targets[nr_targets].saved[0] = entry;
	targets[nr_targets].saved[1] = next;
	targets[nr_targets].saved[2] = third;
	nr_targets++;
	pr_info("sgpatch: %s at %px patched (readback=%08x %08x %08x)\n", name,
		(void *)addr, READ_ONCE(*(u32 *)addr), READ_ONCE(*((u32 *)addr + 1)),
		READ_ONCE(*((u32 *)addr + 2)));
	return 0;
}

static int __init sgpatch_init(void)
{
	char list[256];
	char *p, *tok;

	strscpy(list, symbol, sizeof(list));
	p = list;
	while ((tok = strsep(&p, ",")) != NULL) {
		while (*tok == ' ')
			tok++;
		if (!*tok)
			continue;
		if (nr_targets >= MAX_TARGETS) {
			pr_warn("sgpatch: too many targets, stopping\n");
			break;
		}
		patch_one(tok);
	}
	if (!nr_targets) {
		pr_err("sgpatch: none of '%s' could be patched; refusing\n", symbol);
		return -ENOENT;
	}
	pr_info("sgpatch: %d handler(s) patched\n", nr_targets);
	return 0;
}

static void __exit sgpatch_exit(void)
{
	int i;

	for (i = nr_targets - 1; i >= 0; i--)
		patch_words(targets[i].addr, targets[i].saved,
			    ARRAY_SIZE(targets[i].saved));
	pr_info("sgpatch: unloaded (%d restored)\n", nr_targets);
}

module_init(sgpatch_init);
module_exit(sgpatch_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Neutralise secureguard exec handlers in place");
