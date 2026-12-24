/* SPDX-License-Identifier: Apache-2.0 */
#include "support/umh_core.h"

#include <stddef.h>

static int cw(const struct umh_core_io *io, uint64_t addr, uint64_t value)
{
    uint64_t got = 0;

    if (!io || !io->write64 || !io->read64) return -1;
    if (io->write64(io->ctx, addr, value) != 0) return -1;
    if (io->read64(io->ctx, addr, &got) != 0) return -1;
    return got == value ? 0 : -1;
}

int umh_core_queue(const struct umh_core_io *io, const struct umh_core_facts *f,
                   uint64_t text_base, uint64_t path, uint64_t arg0,
                   uint64_t arg1, uint64_t arg2, uint64_t argv_alias,
                   uint64_t comp_alias, uint64_t envp_alias)
{
    uint64_t host = text_base + f->host.symbol;
    uint64_t list;

    if (!io || !f) return -1;
    /* argv array and the forged completion in the scratch window. */
    if (cw(io, argv_alias, arg0) != 0) return -1;
    if (cw(io, argv_alias + 8, arg1) != 0) return -1;
    if (cw(io, argv_alias + 16, arg2) != 0) return -1;
    list = comp_alias + f->comp_task_list;
    if (cw(io, list, list) != 0) return -1;
    if (cw(io, list + 8, list) != 0) return -1;
    /* Zero-valued fields first; envp/path/argv/complete; work.func last so a host
     * running mid-sequence never calls the helper with a half-built item. */
    if (cw(io, host + f->sub_envp, envp_alias) != 0) return -1;
    if (cw(io, host + f->sub_wait, 0) != 0) return -1;
    if (cw(io, host + f->sub_init, 0) != 0) return -1;
    if (cw(io, host + f->sub_cleanup, 0) != 0) return -1;
    if (cw(io, host + f->sub_complete, comp_alias) != 0) return -1;
    if (cw(io, host + f->sub_path, path) != 0) return -1;
    if (cw(io, host + f->sub_argv, argv_alias) != 0) return -1;
    if (cw(io, host + f->work_func, text_base + f->exec_work) != 0) return -1;
    return 0;
}

static uint32_t field_offset(const struct umh_core_facts *f, int field)
{
    switch (field)
    {
    case UMH_FIELD_FUNC: return f->work_func;
    case UMH_FIELD_COMPLETE: return f->sub_complete;
    case UMH_FIELD_PATH: return f->sub_path;
    case UMH_FIELD_ARGV: return f->sub_argv;
    case UMH_FIELD_ENVP: return f->sub_envp;
    case UMH_FIELD_WAIT: return f->sub_wait;
    case UMH_FIELD_INIT: return f->sub_init;
    case UMH_FIELD_CLEANUP: return f->sub_cleanup;
    default: return 0;
    }
}

void umh_core_restore(const struct umh_core_io *io,
                      const struct umh_core_facts *f, uint64_t text_base)
{
    uint64_t host;

    if (!io || !f || !io->write64 || !io->read64) return;
    host = text_base + f->host.symbol;
    for (int i = 0; i < UMH_FIELD_COUNT; i++)
    {
        uint64_t value;

        if (!f->host.has[i]) continue;
        value = f->host.original[i] == 0 ? 0 : text_base + f->host.original[i];
        (void)io->write64(io->ctx, host + field_offset(f, i), value);
    }
}
