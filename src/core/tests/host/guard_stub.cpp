/* Host stubs for the shared guard driver in the backend dataflow harness:
 * the harness stubs the route write primitives, so it never reaches a real
 * kernel-write or BPF child. */
#include "guard/guard_driver.h"
#include "guard/hooks_defend.h"

#include <cstdio>

extern "C" int hd_auto_enable(const char *module_name, char *reason,
                              size_t reason_len)
{
    (void)module_name;
    if (reason && reason_len)
        std::snprintf(reason, reason_len, "absent (host stub)");
    return 0;
}

extern "C" int guard_driver_parent_run(
        int st_fd, int go_fd, const struct guard_driver_parent_config *cfg,
        const struct kernel_write_primitive *prim)
{
    (void)st_fd;
    (void)go_fd;
    (void)cfg;
    (void)prim;
    return 0;
}
