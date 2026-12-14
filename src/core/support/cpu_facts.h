/* SPDX-License-Identifier: MIT
 *
 * The CPU facts gatherer shared by the timer route and the compat carrier:
 * the affinity/probe census, the cpufreq, and the vendor core_ctl state.
 * The pure policy lives in support/cpu_alloc.{c,h}; this file is the syscall
 * and sysfs side. Normative description: docs/analysis/timer-cpu-allocation-spec.md.
 *
 * One gatherer, not a copy: the timer's census (16 exact-pin rounds over
 * ~160 ms) is the same availability evidence the compat carrier needs, and the
 * AArch32 capability of a 32-bit task is exactly what an exact pin from that
 * task reports.
 */
#ifndef GHOSTLOCK_CPU_FACTS_H
#define GHOSTLOCK_CPU_FACTS_H

#include "support/cpu_alloc.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CPU_FACTS_CENSUS_ROUNDS 16
#define CPU_FACTS_CENSUS_GAP_US 10000
/* The class sample is taken after the census and repeated until two
 * consecutive samples agree, up to this many (10 ms apart). The census's own
 * load is the pressure; a resize in progress is not planned on. */
#define CPU_FACTS_CTL_SAMPLES 3
#define CPU_FACTS_CTL_GAP_US 10000

enum cpu_facts_allowed_mode {
    /* allowed = the caller's sched_getaffinity mask. For an unpinned caller
     * (the timer). */
    CPU_FACTS_ALLOWED_MASK = 0,
    /* allowed = the first exact single-CPU probe succeeded. Required when the
     * calling thread is pre-pinned: the compat helper is forked from the
     * native main pinned to the waiter's CPU, so its current mask is a subset
     * of the process's usable set. The exact pin is the authority, and from a
     * 32-bit task it also filters CPUs without AArch32 EL0. */
    CPU_FACTS_ALLOWED_PROBE = 1,
};

/* Fill facts[0..max_cpus) and restore the caller's affinity mask. Returns the
 * number of facts filled. census_rounds <= 0 means one round (no census
 * evidence beyond the first probe).
 *
 * Order (2026-12-13): the exact-pin census runs first, then core_ctl is
 * sampled for the class until two consecutive samples agree (up to
 * CPU_FACTS_CTL_SAMPLES, CPU_FACTS_CTL_GAP_US apart). The census is the first
 * load the process applies, so the class describes the vendor controller
 * after it, not its idle state; ctl_samples/ctl_changed record the sampling. */
int cpu_facts_gather(struct cpu_fact *facts, int max_cpus, int allowed_mode,
                     int census_rounds, int census_gap_us);

#ifdef __cplusplus
}
#endif

#endif
