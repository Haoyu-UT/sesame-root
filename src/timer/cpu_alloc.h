/* SPDX-License-Identifier: MIT
 *
 * The timer route's CPU allocator: a pure function over the gathered facts.
 * Normative description: docs/analysis/timer-cpu-allocation-spec.md.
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

const char *cpu_alloc_status_name(int status);

#ifdef __cplusplus
}
#endif

#endif
