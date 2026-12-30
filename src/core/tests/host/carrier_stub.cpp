/* Host stubs for the own-pipe R/W carrier and UMH host patch. The backend
 * dataflow harness runs profiles without kernel.pipe/umh facts, so these
 * paths are not entered; the definitions satisfy the backend link and fail
 * closed if a future test selects them. */
#include "support/pipe_rw.h"
#include "support/umh_core.h"

#include <cstdio>

extern "C" {

int pipe_rw_facts_complete(const struct pipe_rw_facts *facts)
{
    (void) facts;
    return 0;
}

int pipe_rw_prepare(struct pipe_rw *p, const struct pipe_rw_facts *facts,
                    char *err, size_t errlen)
{
    (void) p;
    (void) facts;
    if (err && errlen)
        std::snprintf(err, errlen, "host stub");
    return -1;
}

int pipe_rw_prepare_hinted(struct pipe_rw *p, const struct pipe_rw_facts *facts,
                           unsigned page_alloc_id, unsigned kmalloc_id,
                           char *err, size_t errlen)
{
    (void) p;
    (void) facts;
    (void) page_alloc_id;
    (void) kmalloc_id;
    if (err && errlen)
        std::snprintf(err, errlen, "host stub");
    return -1;
}

uint64_t pipe_rw_install_target(const struct pipe_rw *p)
{
    (void) p;
    return 0;
}

uint64_t pipe_rw_marker_va(const struct pipe_rw *p)
{
    (void) p;
    return 0;
}

uint64_t pipe_rw_marker_magic_va(const struct pipe_rw *p)
{
    (void) p;
    return 0;
}

int pipe_rw_select_candidate(struct pipe_rw *p, int index)
{
    (void) p;
    (void) index;
    return -1;
}

uint64_t pipe_rw_pfn_va(const struct pipe_rw_facts *f, uint64_t pfn)
{
    (void) f;
    (void) pfn;
    return 0;
}

uint64_t pipe_rw_direct_of_va(const struct pipe_rw_facts *f, uint64_t va)
{
    (void) f;
    (void) va;
    return 0;
}

uint64_t pipe_rw_page_of_va(const struct pipe_rw_facts *f, uint64_t va)
{
    (void) f;
    (void) va;
    return 0;
}

uint64_t pipe_rw_ops_va(const struct pipe_rw_facts *f)
{
    (void) f;
    return 0;
}

void pipe_rw_marker_reset(struct pipe_rw *p)
{
    (void) p;
}

void pipe_rw_put_entry(const struct pipe_rw_facts *f, uint8_t *entry,
                       uint64_t ops_va, uint64_t struct_page, uint32_t offset,
                       uint32_t len, uint32_t flags)
{
    (void) f;
    (void) entry;
    (void) ops_va;
    (void) struct_page;
    (void) offset;
    (void) len;
    (void) flags;
}

int pipe_rw_arm_read(struct pipe_rw *p, uint64_t target_va, uint32_t len)
{
    (void) p;
    (void) target_va;
    (void) len;
    return -1;
}

int pipe_rw_arm_write(struct pipe_rw *p, uint64_t target_va, uint32_t len)
{
    (void) p;
    (void) target_va;
    (void) len;
    return -1;
}

int pipe_rw_read(struct pipe_rw *p, uint64_t target, void *out, size_t len)
{
    (void) p;
    (void) target;
    (void) out;
    (void) len;
    return -1;
}

int pipe_rw_write(struct pipe_rw *p, uint64_t target, const void *in,
                  size_t len)
{
    (void) p;
    (void) target;
    (void) in;
    (void) len;
    return -1;
}

int pipe_rw_read64(struct pipe_rw *p, uint64_t target, uint64_t *out)
{
    (void) p;
    (void) target;
    (void) out;
    return -1;
}

int pipe_rw_write64(struct pipe_rw *p, uint64_t target, uint64_t value)
{
    (void) p;
    (void) target;
    (void) value;
    return -1;
}

int pipe_rw_read32(struct pipe_rw *p, uint64_t target, uint32_t *out)
{
    (void) p;
    (void) target;
    (void) out;
    return -1;
}

int pipe_rw_write32(struct pipe_rw *p, uint64_t target, uint32_t value)
{
    (void) p;
    (void) target;
    (void) value;
    return -1;
}

int pipe_rw_probe(const struct pipe_rw *p)
{
    (void) p;
    return 0;
}

int pipe_rw_restore(struct pipe_rw *p)
{
    (void) p;
    return 0;
}

void pipe_rw_trace_off(struct pipe_rw *p)
{
    (void) p;
}

int umh_core_host_restorable(const struct umh_core_facts *f)
{
    (void) f;
    return 0;
}

int umh_core_queue(const struct umh_core_io *io,
                   struct umh_core_facts *f, uint64_t text_base,
                   uint64_t path, uint64_t arg0, uint64_t arg1, uint64_t arg2,
                   uint64_t argv_alias, uint64_t comp_alias,
                   uint64_t envp_alias)
{
    (void) io;
    (void) f;
    (void) text_base;
    (void) path;
    (void) arg0;
    (void) arg1;
    (void) arg2;
    (void) argv_alias;
    (void) comp_alias;
    (void) envp_alias;
    return -1;
}

int umh_core_restore(const struct umh_core_io *io,
                     struct umh_core_facts *f, uint64_t text_base)
{
    (void) io;
    (void) f;
    (void) text_base;
    return 0;
}

int umh_core_trigger_key_gc(void)
{
    return 0;
}

} // extern "C"
