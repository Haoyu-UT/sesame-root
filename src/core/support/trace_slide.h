/* SPDX-License-Identifier: MIT */
#ifndef GHOSTLOCK_SUPPORT_TRACE_SLIDE_H
#define GHOSTLOCK_SUPPORT_TRACE_SLIDE_H

/*
 * Shared tracefs runtime-slide leak primitives
 * (docs/analysis/phys-slide-oracle-plan.md): the raw tracefs file operations,
 * the timer_create burst, the raw kmem_cache_alloc record scanner and the pure
 * slide computation. Used by both the timer tool (src/timer/timer.c) and the
 * GhostLock KDP pre-W1 stage so the capture/parse routines exist once.
 */

#include <stddef.h>
#include <stdint.h>

#include "slide_scan.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TRACE_SLIDE_ROOT "/sys/kernel/tracing"
#define TRACE_SLIDE_DEFAULT_KB 2048

/* Write `text` to a tracefs file opened O_WRONLY. 0 on success (any
 * non-negative write), -1 with errno preserved otherwise. */
int trace_slide_write_file(const char *path, const char *text);

/* The kmem events this code arms through events/kmem/rss_stat/trigger. */
enum trace_slide_kmem_event {
    TRACE_KMEM_CACHE_ALLOC = 0,
    TRACE_KMEM_KMALLOC,
    TRACE_KMEM_MM_PAGE_ALLOC,
    TRACE_KMEM_MM_PAGE_FREE,
    TRACE_KMEM_EVENT_COUNT
};

/*
 * Stage-scoped tracefs state.
 * One scope owns the events it arms (reference-counted per event so two
 * in-process users can share one trigger), the ring expansion and the prior
 * tracing_on/buffer_size_kb values, and restores all of it in scope_end.
 *
 * Event enable/removal goes through the rss_stat trigger file, the only path
 * that works from the shell domain:
 *   enable : "enable_event:kmem:<event>"   (an already-present trigger is
 *            EEXIST -> success; the scope claims it and removes it at end)
 *   remove : "!enable_event:kmem:<event>"  (disable_event is NOT removal: the
 *            kernel parses it as a second ETT_EVENT_ENABLE trigger and
 *            rejects it EEXIST)
 */
struct trace_slide_scope {
    int saved_tracing_on;                            /* -1 when unreadable */
    int saved_buffer_kb;                             /* -1 when unreadable */
    int buffer_owned;                                /* scope_buffer resized */
    int buffer_applied_kb;                           /* last size requested */
    unsigned char event_refs[TRACE_KMEM_EVENT_COUNT]; /* per-event owners */
    int active;
};

/* Record the prior tracing_on / buffer_size_kb state. */
void trace_slide_scope_begin(struct trace_slide_scope *s);

/* Size the per-CPU ring buffers to at least want_kb (never shrinks a larger
 * prior; a no-op once the scope already applied at least want_kb). Returns the
 * parsed readback in kB (0 when unreadable) and stores the write result in
 * *write_rc when non-NULL. */
unsigned long trace_slide_scope_buffer(struct trace_slide_scope *s, int want_kb,
                                       int *write_rc);

/* Arm `ev` through the rss_stat trigger file. 0 on success (including EEXIST:
 * the same trigger is already present and is claimed by this scope); -1 with
 * errno otherwise. The first owner writes the trigger; nested enables only
 * increment the reference count. */
int trace_slide_scope_enable(struct trace_slide_scope *s,
                             enum trace_slide_kmem_event ev);

/* Drop one owner of `ev`; the last owner removes the trigger with
 * "!enable_event:kmem:<event>". Best effort. */
void trace_slide_scope_release(struct trace_slide_scope *s,
                               enum trace_slide_kmem_event ev);

/* Best-effort teardown, idempotent: tracing_on=0, remove every still-owned
 * trigger with "!enable_event:kmem:<event>", restore buffer_size_kb when this
 * scope resized it, clear the trace ring, restore the saved tracing_on.
 * Returns 0 when every step succeeded, -1 with errno of the first failure. */
int trace_slide_scope_end(struct trace_slide_scope *s);

/* Strict parser for the buffer_size_kb readback: a single decimal integer
 * with optional surrounding whitespace. Returns 0 and fills *out on success. */
int trace_slide_parse_kb(const char *s, unsigned long *out);

/* Lenient parser for the pre-existing buffer_size_kb readback: `N` or the
 * cold-boot `N (expanded: M)` form both yield N (the current per-CPU size);
 * "X" (heterogeneous) and other text are rejected. Returns 0/-1. */
int trace_slide_parse_buffer_prior(const char *s, unsigned long *out);

/* Reset the trace buffers through the only path that performs a reset (an
 * O_TRUNC open of the trace file; writes to it are a no-op stub). */
int trace_slide_clear(void);

/* Write "0"/"1" to tracing_on. Returns 0/-1. */
int trace_slide_tracing_on(int on);

/* Discard whatever is pending in one CPU's raw trace pipe (nonblocking). */
void trace_slide_drain_cpu(int cpu);

/* Read up to cap bytes from one CPU's trace_pipe_raw (O_NONBLOCK). Returns
 * the byte count, or -1 when the file cannot be opened. */
long trace_slide_read_cpu(int cpu, unsigned char *buf, size_t cap);

/* Fault 128 fresh anonymous pages, generating the rss_stat events that arm
 * an enable_event trigger for kmem_cache_alloc. Returns 0, or -1 on mmap
 * failure. */
int trace_slide_prime_event(void);

/* Create up to `count` SIGEV_NONE CLOCK_MONOTONIC timers; returns the number
 * that succeeded (one posix_timers_cache allocation each). */
int trace_slide_timer_burst(int count);

/*
 * Scan raw trace bytes for same-pid kmem_cache_alloc records.
 * Record layout: pid at [i-4], call_site at [i], ptr at [i+8], bytes_req at
 * [i+16], bytes_alloc at [i+24], and the 6.18-shifted copy at [i+32]. When
 * `sizes` is non-NULL, one of those three fields must equal an entry. Only
 * records whose site is a kernel pointer passing the page-aligned slide
 * invariant against `static_site` are bucketed (by full site); ptr must also
 * be a kernel pointer. Returns the candidate record count and fills the
 * buckets; sets *overflow when more distinct sites appear than max_buckets.
 */
int trace_slide_scan_sites(const unsigned char *b, size_t n, int pid,
                           uint64_t static_site,
                           const uint64_t *sizes, int n_sizes, int allow_zero,
                           struct timer_slide_bucket *buckets, int max_buckets,
                           int *n_buckets, int *overflow);

/*
 * Pure slide computation:
 *   text_slide = call_site - (link_base + static_offset)
 * validated by the arm64 invariant (page-aligned, < 2^52; an exact static-site
 * match yields slide 0 for an aligned boot), and
 *   phys_slide = ((text_slide & 0x1fffff) - (kernel_phys_load & 0x1fffff))
 *                mod 2 MiB.
 * Returns 0 and fills the outputs, -1 when the invariant fails. Either output
 * pointer may be NULL.
 */
int trace_slide_compute(uint64_t call_site, uint64_t link_base,
                        uint64_t static_offset, uint64_t kernel_phys_load,
                        uint64_t *text_slide_out, uint64_t *phys_slide_out);

#ifdef __cplusplus
}
#endif

#endif
