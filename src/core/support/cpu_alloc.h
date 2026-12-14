/* SPDX-License-Identifier: MIT
 *
 * The shared CPU placement model: the timer route's request table and the
 * carrier (compat and native) placement, fail-closed at the pin.
 *
 * Two runtime objects:
 *   - struct cpu_status   the factful CPU status (the census, read-only);
 *   - struct pinning_layout  the planned and actual CPU masks, per request.
 * The rules are data: one struct pinning_request per requester, with its
 * class limit, rank, failure, co-residency conflicts and the one allowed
 * terminal share.  Normative descriptions: docs/analysis/timer-cpu-allocation-spec.md
 * and docs/analysis/carrier-cpu-placement-spec.md.
 *
 * The allocator performs no syscalls and no I/O. timer.c gathers the facts
 * (affinity, exact probes, census, core_ctl sysfs), builds the status, calls
 * cpu_timer_plan(), and then pins each request and reports its actual CPU.
 */
#ifndef TIMER_CPU_ALLOC_H
#define TIMER_CPU_ALLOC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CPU_ALLOC_MAX_CPUS 8
#define CPU_ALLOC_MAX_REQUESTS 16
#define CPU_ALLOC_MAX_STAGES 8

enum cpu_alloc_status {
    CPU_ALLOC_OK = 0,
    CPU_ALLOC_E_NO_CPU = -1,
    CPU_ALLOC_E_VICTIM = -2,
    CPU_ALLOC_E_LOGGER = -3,
    CPU_ALLOC_E_TRIGGER = -4,
    CPU_ALLOC_E_CARRIER = -5,
    CPU_ALLOC_E_REQUEST = -6,
};

enum cpu_alloc_trigger {
    CPU_ALLOC_TRIGGER_KILLABLE = 1,
    CPU_ALLOC_TRIGGER_CORE_STATE = 2,
};

/* One CPU's facts. The core_ctl fields are zero with ctl_present = 0 when the
 * controller is absent or unreadable; probes == 0 means the census did not
 * run for this CPU. */
struct cpu_fact {
    int cpu;
    int allowed;
    int probe_ok;
    unsigned long freq; /* kHz; 0 = unknown */
    int ctl_present;
    int ctl_cluster;
    int ctl_enable;
    int ctl_min;
    int ctl_max;
    int ctl_active;
    int ctl_need;
    int ctl_paused;
    int ctl_busy;
    int ctl_not_preferred;
    int probes;
    int refusals;
    /* The post-census core_ctl sample (2026-12-13): how many samples the
     * gather took for the stability pair, and whether any ctl field moved
     * between them. Diagnostics only; the allocator never reads these. */
    int ctl_samples;
    int ctl_changed;
};

/* The factful CPU status: the census, one entry per CPU, read-only. */
struct cpu_status {
    struct cpu_fact cpu[CPU_ALLOC_MAX_CPUS];
    int n;
};

enum pin_shape {
    PIN_EXACT = 0, /* one CPU per count (or a list of count CPUs) */
    PIN_MASK,      /* up to count CPUs used as a mask */
    PIN_SET,       /* every eligible CPU */
    PIN_ATTACHED,  /* copy the first CPU of another request */
};

enum pin_rank {
    PIN_FAST = 0,  /* frequency desc, class, refusals, id */
    PIN_STABLE,    /* class, refusals, frequency desc, id */
    PIN_LOW,       /* class, refusals, id */
    PIN_SLOW,      /* class, refusals, frequency asc, id: a long hold */
};

/* One requester's rules. No CPU data and no runtime state. */
struct pinning_request {
    const char *name;
    unsigned char shape;
    unsigned char count;   /* 0 = all eligible (PIN_SET) */
    unsigned char cls_max; /* S0..S3 */
    unsigned char rank;
    int fail;              /* status when no CPU and no share */
    const char *const *conflict;
    unsigned n_conflict;   /* request names: never co-resident */
    const char *const *may_share;
    unsigned n_share;      /* request names: terminal co-residency only */
    const char *attach;    /* PIN_ATTACHED: the request to copy */
    const char *empty_except; /* PIN_SET: if none eligible, all except this */
    unsigned char stage_first; /* the lifetime interval [stage_first, stage_last] */
    unsigned char stage_last;
};

/* The planned and actual assignment, per request. A mask bit i means CPU i.
 * Only the requests in `active` consume or conflict CPUs: a stage adds the
 * requests it needs and removes the ones it has retired, so a later stage is
 * not starved by requests that are not running yet. Count, state and sharing
 * are derived; nothing is stored twice. */
struct pinning_layout {
    const struct pinning_request *req;
    int n_req;
    unsigned active; /* bit per request index */
    unsigned planned[CPU_ALLOC_MAX_REQUESTS];
    unsigned actual[CPU_ALLOC_MAX_REQUESTS];
};

/* Initialize a layout over a request table (validated). No request is active. */
int pinning_init(struct pinning_layout *l,
                 const struct pinning_request *reqs, int n_req);

/* Add/remove one request by name/index. A removed request's planned and actual
 * CPUs are freed for the next active request; remove it only after the thread
 * has retired. */
int pinning_activate(struct pinning_layout *l, const char *name);
int pinning_deactivate(struct pinning_layout *l, int req);

/* Plan every active request that does not have an actual CPU yet, in table
 * order, against the active planned/actual masks. */
int pinning_plan_active(struct pinning_layout *l, const struct cpu_status *st);

/* Fill only the active requests that have no planned CPU yet (the others keep
 * their CPU). Used by the timeline planner so a request that spans stages
 * keeps its CPU. */
int pinning_plan_new(struct pinning_layout *l, const struct cpu_status *st);

/* The time-expanded plan: for each stage in [0, n_stages), a layout holding
 * the requests whose [stage_first, stage_last] interval covers that stage.
 * A request whose interval ended frees its CPU; a continuing or newly active
 * request keeps/gets its CPU; the CPUs are therefore reused across disjoint
 * intervals. */
int pinning_plan_timeline(const struct cpu_status *st,
                          const struct pinning_request *reqs, int n_req,
                          int n_stages, struct pinning_layout *stages);

/* Plan the whole table at once (every request active). */
int pinning_plan(const struct cpu_status *st,
                 const struct pinning_request *reqs, int n_req,
                 struct pinning_layout *out);

/* The timer's layout over its own table, with no request active. */
int cpu_timer_layout_init(struct pinning_layout *l, int trigger);

/* Plan the timer's whole table at once (every request active). */
int cpu_timer_plan(const struct cpu_status *st, int trigger,
                   struct pinning_layout *out);

/* Record a pinned CPU for a request. Rejects a class violation and any CPU
 * held by a conflicting request, except the request's may_share partner. */
int pinning_pin(struct pinning_layout *l, const struct cpu_status *st,
                int req, int cpu);

/* The runtime fallback after a refused planned CPU: the role's rank within
 * its class limit, excluding every conflicting request's planned/actual CPU
 * and avoid_cpu; if none, the may_share partner's CPU; else the request's
 * failure code. */
int pinning_fallback(struct pinning_layout *l, const struct cpu_status *st,
                     int req, int avoid_cpu);

/* The may_share partner the request is co-resident with, or -1. */
int pinning_shared_with(const struct pinning_layout *l, int req);

int pinning_find(const struct pinning_layout *l, const char *name);
int pinning_planned_cpu(const struct pinning_layout *l, int req);
int pinning_actual_cpu(const struct pinning_layout *l, int req);
unsigned pinning_mask(const struct pinning_layout *l, int req);

/* The fact's stability class (0 = S0 ... 3 = S3), for diagnostics. */
int cpu_alloc_class(const struct cpu_fact *f);

const char *cpu_alloc_status_name(int status);

/* The carrier placement (compat and native): the stamp-holding waiter, the
 * consumer that drives the walk, and the driver thread. Every role requires
 * class <= S1; the driver may share the consumer when there is no third
 * stable CPU, never the waiter. A missing pair is CPU_ALLOC_E_CARRIER. */
struct cpu_carrier_plan {
    int waiter;
    int consumer;
    int driver;
};

int cpu_alloc_carrier(const struct cpu_fact *facts, int n,
                      struct cpu_carrier_plan *out);

#ifdef __cplusplus
}
#endif

#endif
