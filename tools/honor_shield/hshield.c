// SPDX-License-Identifier: GPL-2.0
/*
 * hshield — silence HONOR kernel_stp report uploads (Phase 4 P5 Steps A + B only).
 *
 * Automatic, self-contained loader design mirroring sgpatch.c:
 *  - ZERO module_param options: symbol addresses resolve inside the kernel from
 *    kernel_stp's own core_kallsyms (finds LOCAL data symbols too, KASLR applied).
 *  - Step A: NULL out g_kernel_stp_kobj ONLY after checking the slot lies inside
 *    kernel_stp's core memory range and kernel_stp_upload carries its `cbz` NULL
 *    guard within its first 16 instructions (meaning it checks the kobject
 *    pointer for NULL before kmalloc/kobject_uevent_env). Counts only an actual
 *    non-NULL -> NULL transition as applied.
 *  - Step B: detach the scanner list head (self-link) under
 *    mutex_trylock/msleep bounded to <= 500 ms (never blocking mutex_lock in
 *    module_init), walking at most 64 kernel-VA-checked nodes, writing only when
 *    the walk is clean and at least one node was detached. Orphan nodes' own
 *    links stay untouched; nothing is freed, no kobject_put, no list_del.
 *  - Returns -ENOENT when NO step newly applied, so the kernel loader frees and
 *    unloads this helper immediately (nothing left in /proc/modules). Returns 0
 *    with no module_exit (resident inert `[permanent]`, no hooks/timers/sysfs) only
 *    when at least one step took effect.
 *  - Steps C (rootscan timers/work/notifiers) are deliberately not included.
 *    Never patches .text, never touches rainbow/libc_sec_dlkm, never reads or
 *    writes /proc/kernel_stp, never signals or freezes any userspace process.
 *
 * Harness test hook (compile-time -D only, never a module parameter):
 *  -DHSHIELD_TEST_BAD_SYM renames the lookup names so QEMU's negative gate can
 *  verify clean -ENOENT auto-unload without any shipped module parameter.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/delay.h>
#include <linux/elf.h>

#ifndef HSHIELD_KOBJ_SYM
#define HSHIELD_KOBJ_SYM "g_kernel_stp_kobj"
#endif
#ifndef HSHIELD_LIST_SYM
#define HSHIELD_LIST_SYM "g_stp_scanner_node"
#endif
#ifndef HSHIELD_LOCK_SYM
#define HSHIELD_LOCK_SYM "stp_scanner_list_lock"
#endif
#ifndef HSHIELD_UPLOAD_SYM
#define HSHIELD_UPLOAD_SYM "kernel_stp_upload"
#endif

#ifdef HSHIELD_TEST_BAD_SYM
#undef HSHIELD_KOBJ_SYM
#undef HSHIELD_LIST_SYM
#undef HSHIELD_LOCK_SYM
#undef HSHIELD_UPLOAD_SYM
#define HSHIELD_KOBJ_SYM "hshield_no_such_kobj"
#define HSHIELD_LIST_SYM "hshield_no_such_list"
#define HSHIELD_LOCK_SYM "hshield_no_such_lock"
#define HSHIELD_UPLOAD_SYM "hshield_no_such_upload"
#endif

#define HS_MAX_NODES 64
#define HS_LOCK_TRIES 25
#define HS_LOCK_SLEEP_MS 20

static bool hs_ptr_ok(const void *p)
{
	return (unsigned long)p >= 0xffff000000000000ULL;
}

static bool hs_kernel_va(unsigned long v)
{
	return (v >> 48) == 0xffffUL;
}

static struct module *hs_find_module(const char *name)
{
	struct module *m = THIS_MODULE;

	do {
		if (hs_ptr_ok(m) && m->state != MODULE_STATE_UNFORMED &&
		    !strcmp(m->name, name))
			return m;
		m = list_next_entry(m, list);
		if (!hs_ptr_ok(m))
			return NULL;
	} while (m != THIS_MODULE);
	return NULL;
}

/* Same lookup pattern as sgpatch's sg_module_symbol: kernel_stp's own
 * core_kallsyms (runtime relocated st_value, includes LOCAL b/d symbols). */
static unsigned long hs_module_symbol(struct module *m, const char *name)
{
	const struct mod_kallsyms *ks = &m->core_kallsyms;
	unsigned int i;

	if (!hs_ptr_ok(ks->symtab) || !hs_ptr_ok(ks->strtab) ||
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

static bool hs_in_core_range(struct module *m, unsigned long addr, unsigned long bytes)
{
	unsigned long base = (unsigned long)m->core_layout.base;
	unsigned long size = (unsigned long)m->core_layout.size;

	if (!hs_ptr_ok((void *)base) || size == 0 || bytes == 0 || addr < base)
		return false;
	if (addr - base > size || bytes > size - (addr - base))
		return false;
	return true;
}

/* Step A: g_kernel_stp_kobj NULL silencing, guarded by kernel_stp_upload cbz. */
static void hs_step_a(struct module *m, int *applied, const char **reason)
{
	unsigned long slot = hs_module_symbol(m, HSHIELD_KOBJ_SYM);
	unsigned long fn = hs_module_symbol(m, HSHIELD_UPLOAD_SYM);
	unsigned long cur;
	bool cbz_found = false;
	int i;

	*applied = 0;
	if (!slot || !fn) {
		*reason = "sym-missing";
		return;
	}
	if (!hs_in_core_range(m, slot, sizeof(void *)) || (slot & 7)) {
		*reason = "range-check";
		return;
	}
	if (!hs_in_core_range(m, fn, 16 * sizeof(u32))) {
		*reason = "fn-range-check";
		return;
	}
	for (i = 0; i < 16; i++) {
		u32 insn = READ_ONCE(*(u32 *)(fn + i * sizeof(u32)));

		/* arm64 cbz w/x: bit31 (sf) ignored by mask, bit24==0 separates cbz from cbnz */
		if ((insn & 0x7f000000u) == 0x34000000u) {
			cbz_found = true;
			break;
		}
	}
	if (!cbz_found) {
		*reason = "no-cbz-guard";
		return;
	}

	cur = (unsigned long)READ_ONCE(*(void **)slot);
	if (cur != 0 && !hs_kernel_va(cur)) {
		*reason = "slot-not-kernel-ptr";
		return;
	}
	if (cur == 0) {
		*reason = "already-null";
		pr_info("HSHIELD step=A state=already-null\n");
		return;
	}

	WRITE_ONCE(*(void **)slot, NULL);
	if (READ_ONCE(*(void **)slot) != NULL) {
		*reason = "write-verify-failed";
		return;
	}
	*applied = 1;
	*reason = "applied";
	pr_info("HSHIELD step=A ok kobj=NULL\n");
	return;
}

/* Step B: detach g_stp_scanner_node under bounded mutex_trylock. */
static void hs_step_b(struct module *m, int *applied, int *drained, const char **reason)
{
	unsigned long head_addr = hs_module_symbol(m, HSHIELD_LIST_SYM);
	unsigned long lock_addr = hs_module_symbol(m, HSHIELD_LOCK_SYM);
	struct list_head *head, *p;
	bool locked = false;
	bool bad_ptr = false;
	int i, n = 0;

	*applied = 0;
	*drained = 0;
	if (!head_addr || !lock_addr) {
		*reason = "sym-missing";
		return;
	}
	if (!hs_in_core_range(m, head_addr, sizeof(struct list_head)) || (head_addr & 7) ||
	    !hs_in_core_range(m, lock_addr, sizeof(struct mutex)) || (lock_addr & 3)) {
		*reason = "range-check";
		return;
	}

	for (i = 0; i < HS_LOCK_TRIES; i++) {
		if (mutex_trylock((struct mutex *)lock_addr)) {
			locked = true;
			break;
		}
		msleep(HS_LOCK_SLEEP_MS);
	}
	if (!locked) {
		*reason = "lock-busy";
		pr_info("HSHIELD step=B skip reason=lock-busy\n");
		return;
	}

	head = (struct list_head *)head_addr;
	p = READ_ONCE(head->next);
	while (p != head && n < HS_MAX_NODES) {
		if (!hs_ptr_ok(p) || ((unsigned long)p & 7) ||
		    !hs_kernel_va((unsigned long)p)) {
			bad_ptr = true;
			break;
		}
		n++;
		p = READ_ONCE(p->next);
	}

	if (bad_ptr || p != head) {
		/* bad_ptr (non-kernel-VA/corrupt node) or hit the 64-node cap without
		 * returning to head (cyclic/corrupt longer list): refuse to write. */
		pr_info("HSHIELD step=B skip reason=%s n=%d\n",
			bad_ptr ? "node-ptr" : "walk-cap", n);
		mutex_unlock((struct mutex *)lock_addr);
		*reason = bad_ptr ? "node-ptr" : "walk-cap";
		return;
	}
	if (n == 0) {
		mutex_unlock((struct mutex *)lock_addr);
		*reason = "already-empty";
		pr_info("HSHIELD step=B state=already-empty\n");
		return;
	}

	WRITE_ONCE(head->next, head);
	WRITE_ONCE(head->prev, head);
	mutex_unlock((struct mutex *)lock_addr);

	*applied = 1;
	*drained = n;
	*reason = "applied";
	pr_info("HSHIELD step=B ok drained=%d self_linked=%d\n", n,
		READ_ONCE(head->next) == head && READ_ONCE(head->prev) == head);
	return;
}

static int __init hshield_init(void)
{
	struct module *m = hs_find_module("kernel_stp");
	const char *a_reason = "not-run", *b_reason = "not-run";
	int a_applied = 0, b_applied = 0, drained = 0;

	if (!m) {
		pr_info("HSHIELD-SKIP reason=module-not-found\n");
		return -ENOENT;
	}

	hs_step_a(m, &a_applied, &a_reason);
	hs_step_b(m, &b_applied, &drained, &b_reason);

	if (a_applied || b_applied) {
		pr_info("HSHIELD-OK a=%d b=%d drained=%d\n", a_applied, b_applied, drained);
		return 0;
	}

	pr_info("HSHIELD-SKIP a=%s b=%s\n", a_reason, b_reason);
	return -ENOENT;
}

module_init(hshield_init);
/* Intentionally NO module_exit: stays resident inert (`[permanent]`) only when
 * module_init returns 0 (a step applied); on -ENOENT kernel frees it. */
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("HONOR kernel_stp report neutralization (Steps A+B)");
