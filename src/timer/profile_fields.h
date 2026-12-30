/* SPDX-License-Identifier: MIT
 *
 * The 98260 timer tool's document mapper: the app-rendered canonical JSON to
 * the tool's `timer_profile`. The tree parser is the shared
 * `core/profile/json.{c,h}`; this unit owns only the timer engine's keys
 * (`timer`, plus the `kernel` facts the fake-cred overlay shares with the
 * ghostlock engine).
 */
#ifndef TIMER_PROFILE_FIELDS_H
#define TIMER_PROFILE_FIELDS_H

#include <stddef.h>

#include "kbuilds.h"
#include "support/pipe_rw.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The fake-cred overlay, in bytes from the start of the cred object. */
struct cred_layout
{
    unsigned usage_size;
    unsigned caps_offset;
    unsigned caps_count;
    unsigned security_offset;
    unsigned user_offset;
    unsigned user_ns_offset; /* 0 = absent */
    unsigned ucounts_offset; /* 0 = absent */
    unsigned group_info_offset;
    unsigned sid_offset; /* inside the SELinux blob; 0 = absent */
    /* Byte offset of the SELinux cred blob inside cred->security
     * (selinux_blob_sizes.lbs_cred). 0 = SELinux is the first cred-blob LSM
     * (no Landlock ahead of it); nonzero when another cred-blob LSM (e.g.
     * Landlock) owns the earlier bytes of the composite blob. */
    unsigned security_blob;
};

/* Where the mm_page_alloc raw record carries gfp_flags: 0x14/4 on 5.10,
 * 0x18/8 on 6.x.  The tool's frag/slab discriminator reads this field. */
struct trace_layout
{
    unsigned page_gfp_offset;
    unsigned page_gfp_size;
};

struct timer_profile
{
    char release[128];
    int version;
    int has_fake; /* the block carries the fake group (> 0) */
    struct kbuild kb;
    struct cred_layout cred;
    int has_cred;
    struct trace_layout trace;
    int has_trace;
    unsigned timer_node_off; /* 0 = absent */
    unsigned trigger;        /* 1 = killable, 2 = core_state; 0 = missing */
    /* kernel.symbols.sig_enforce resolved to image_base + offset; 0 = absent
     * (CONFIG_MODULE_SIG off, or the symbol lacked the 8-byte write gap). */
    unsigned long long sig_enforce;
    /* kernel.symbols.kptr_restrict resolved to image_base + offset; 0 =
     * absent (the vivo hooks_defend neutraliser can still run at
     * kptr_restrict <= 1, but needs this when kptr_restrict is 2). */
    unsigned long long kptr_restrict;
    /* selinux_state field bytes: enforcing 0 (5.4: 1), initialized 2
     * (6.6+: 1). Profile values override the release defaults. */
    unsigned selinux_enforcing_off;
    unsigned selinux_initialized_off;

    /* The KDP-safe mode (docs/analysis/pipe-rw-carrier-plan.md). */
    unsigned long long image_base; /* kernel.image_base */
    int has_image_base;
    unsigned long long scratch_image; /* ghostlock.anchor.scratch */
    int has_scratch;
    unsigned long long phys_load; /* devices.<id>.phys.load */
    int has_phys_load;
    unsigned long long phys_offset_doc; /* devices.<id>.phys.offset */
    int has_phys_offset_doc;
    struct pipe_rw_facts pipe;
    int has_pipe;
    struct
    {
        unsigned long long exec_work;
        unsigned work_func;
        unsigned sub_complete, sub_path, sub_argv, sub_envp, sub_wait,
            sub_init, sub_cleanup;
        unsigned comp_task_list;
        unsigned long long host_symbol;
        int host_kind; /* 2 key_gc (only policy-approved host); 0 = none */
        int host_restorable;
        unsigned char host_has[8];
        unsigned long long host_original[8];
        int present;
    } umh;
    int kdp;
    int safe_mode;
};

#define TIMER_PROFILE_MAX_BYTES (1u << 20)

/* Parse a canonical JSON profile document.  Returns 0 on success; -1 on error
 * with a message in err. */
int timer_profile_parse(const char *text, size_t len, struct timer_profile *out,
                        char *err, size_t errlen);

/* Read a document from a path ("-" = stdin) and parse it. */
int timer_profile_load(const char *path, struct timer_profile *out, char *err,
                       size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* TIMER_PROFILE_FIELDS_H */
