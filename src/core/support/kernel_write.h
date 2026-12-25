/* GhostLock — route-independent kernel zero-write primitive.
 *
 * The exploit routes own the actual write machinery (timer stage_write,
 * GhostLock attack_write, pipe_rw, ...).  Shared policies such as the vivo
 * guard neutraliser take this callback instead of calling a route primitive
 * directly, so the same plan/retry/verify driver runs on every route.
 */
#ifndef GHOSTLOCK_SUPPORT_KERNEL_WRITE_H
#define GHOSTLOCK_SUPPORT_KERNEL_WRITE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One 8-byte zero write.  Returns 0 only when the route primitive reports a
 * landed write; nonzero on failure. */
typedef int (*kernel_write_zero_fn)(void *ctx, uint64_t addr, const char *what);

struct kernel_write_primitive {
    void *ctx;
    kernel_write_zero_fn write_zero;
};

#ifdef __cplusplus
}
#endif

#endif
