/* SPDX-License-Identifier: MIT
 *
 * The shared CPU allocator: the timer route's role map and the carrier
 * (compat and native) placement, fail-closed at the pin. A pure function over
 * the gathered facts. Normative descriptions: docs/analysis/timer-cpu-allocation-spec.md
 * and docs/analysis/carrier-cpu-placement-spec.md.
 *
 * The allocator performs no syscalls and no I/O. timer.c gathers the facts
 * (affinity, exact probes, census, core_ctl sysfs), calls cpu_alloc(), and
 * then pins the roles and reports their actual CPUs.
 */
#ifndef TIMER_CPU_ALLOC_H
#define TIMER_CPU_ALLOC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CPU_ALLOC_MAX_CPUS 8
#define CPU_ALLOC_LOCKERS 3
#define CPU_ALLOC_LEAK_MASK_MAX 3

enum cpu_alloc_trigger {
    CPU_ALLOC_TRIGGER_KILLABLE = 1,
    CPU_ALLOC_TRIGGER_CORE_STATE = 2,
};

enum cpu_alloc_status {
    CPU_ALLOC_OK = 0,
    CPU_ALLOC_E_NO_CPU = -1,
    CPU_ALLOC_E_VICTIM = -2,
    CPU_ALLOC_E_LOGGER = -3,
    CPU_ALLOC_E_TRIGGER = -4,
    CPU_ALLOC_E_CARRIER = -5,
};

enum cpu_alloc_role {
    CPU_ALLOC_ROLE_VICTIM = 0,
    CPU_ALLOC_ROLE_LOGGER,
    CPU_ALLOC_ROLE_LOCKER,
    CPU_ALLOC_ROLE_GATE,
    CPU_ALLOC_ROLE_CRASH,
    CPU_ALLOC_ROLE_WAKE,
    CPU_ALLOC_ROLE_LEAK,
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
};

struct cpu_plan {
    int victim;
    int logger;
    int locker_cpu[CPU_ALLOC_LOCKERS]; /* the distinct chosen list */
    int n_locker_cpu;
    int locker_slot[CPU_ALLOC_LOCKERS]; /* slot i -> locker_cpu[i % n] */
    int gate;                           /* -1 for the killable trigger */
    int crash;                          /* -1 for the killable trigger */
    int wake;
    int leak_mask[CPU_ALLOC_LEAK_MASK_MAX];
    int n_leak;
    int early_spray[CPU_ALLOC_MAX_CPUS];
    int n_early;
    int after_spray[CPU_ALLOC_MAX_CPUS];
    int n_after;
    int leader;
    int sentinel;
};

/* Returns CPU_ALLOC_OK or a negative cpu_alloc_status. */
int cpu_alloc(const struct cpu_fact *facts, int n, int trigger, struct cpu_plan *out);

/* The carrier placement (compat and native): the stamp-holding waiter,
 * the consumer that drives the walk, and the driver thread (the helper's
 * main/owner) that must stay off the waiter. Every role requires class <= S1
 * (no refusals, not paused, not the prime trap). Waiter and consumer are
 * always distinct; the driver takes a third distinct CPU when one exists,
 * otherwise it shares the consumer (driver == consumer, logged) -- never the
 * waiter. A missing pair is CPU_ALLOC_E_CARRIER, never a CPU outside the stable
 * set; the caller retries with a fresh census, not with a different CPU. */
struct cpu_carrier_plan {
    int waiter;
    int consumer;
    int driver;
};

int cpu_alloc_carrier(const struct cpu_fact *facts, int n, struct cpu_carrier_plan *out);

/* The fact's stability class (0 = S0 ... 3 = S3), for diagnostics. */
int cpu_alloc_class(const struct cpu_fact *f);

/* The runtime fallback after a planned CPU is refused at pin time. Uses the
 * role's rank order and class limit; skips the role's avoid set and the CPUs
 * already held by other roles (their actuals). The caller passes the refused
 * CPU in avoid or taken; a retry of it is a separate, explicit step.
 * Returns a CPU >= 0, or the role's failure code (E_VICTIM / E_TRIGGER /
 * E_NO_CPU). */
int cpu_alloc_fallback(const struct cpu_fact *facts, int n, int role,
                       const int *avoid, int n_avoid,
                       const int *taken, int n_taken);

const char *cpu_alloc_status_name(int status);

#ifdef __cplusplus
}
#endif

#endif
