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

extern "C" int guard_stage_parent_resolve(int mode, const char *module_name,
                                          const char *mode_label,
                                          guard_driver_log_fn log,
                                          void *log_opaque)
{
    const char *label = mode_label ? mode_label : "";
    char line[256];
    if (mode == 2 /* GUARD_STAGE_MODE_OFF */) {
        std::snprintf(line, sizeof line,
                      "[+] guard neutralise off: %s skipped", label);
        if (log) log(log_opaque, line);
        return 0;
    }
    if (mode == 1 /* GUARD_STAGE_MODE_ON */) {
        std::snprintf(line, sizeof line, "[+] guard neutralise on: %s", label);
        if (log) log(log_opaque, line);
        return 1;
    }
    char why[160] = "";
    const int en = hd_auto_enable(module_name, why, sizeof why);
    std::snprintf(line, sizeof line,
                  "[+] guard neutralise auto: %s enable=%d reason=%s", label,
                  en, why);
    if (log) log(log_opaque, line);
    return en ? 1 : 0;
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
