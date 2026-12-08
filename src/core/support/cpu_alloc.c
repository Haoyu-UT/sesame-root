/* SPDX-License-Identifier: MIT
 *
 * The shared CPU allocator (the timer route and both carriers).
 * See support/cpu_alloc.h, docs/analysis/timer-cpu-allocation-spec.md and
 * docs/analysis/carrier-cpu-placement-spec.md.
 */
#include "support/cpu_alloc.h"

#include <string.h>

enum {
    CLS_S0 = 0,
    CLS_S1,
    CLS_S2,
    CLS_S3,
};

struct cand {
    const struct cpu_fact *f;
    int cls;
};

static int fact_valid(const struct cpu_fact *f)
{
    return f->cpu >= 0 && f->cpu < CPU_ALLOC_MAX_CPUS;
}

static int verified(const struct cpu_fact *f)
{
    return fact_valid(f) && f->allowed && f->probe_ok && f->probes > 0;
}

/* The stability class. A refusal or a paused CPU is S3; the controller's
 * own state refines the rest. An absent controller makes a non-refusing CPU
 * S0 (the census is then the only source). */
static int cpu_class(const struct cpu_fact *f)
{
    if (f->refusals > 0 || f->ctl_paused)
        return CLS_S3;
    if (!f->ctl_present)
        return CLS_S0;
    if (f->ctl_enable == 0)
        return CLS_S0;
    if (f->ctl_max - f->ctl_min <= 0)
        return CLS_S0;
    if (f->ctl_min == 0)
        return CLS_S3; /* the prime trap */
    if (f->ctl_need >= f->ctl_active)
        return CLS_S1;
    return CLS_S2; /* active > need */
}

static int cmp_freq_desc(unsigned long a, unsigned long b)
{
    if (a == b)
        return 0;
    return a > b ? -1 : 1;
}

static int cmp_fast(const struct cand *a, const struct cand *b)
{
    int r = cmp_freq_desc(a->f->freq, b->f->freq);

    if (r)
        return r;
    if (a->cls != b->cls)
        return a->cls < b->cls ? -1 : 1;
    if (a->f->refusals != b->f->refusals)
        return a->f->refusals < b->f->refusals ? -1 : 1;
    return a->f->cpu < b->f->cpu ? -1 : (a->f->cpu > b->f->cpu ? 1 : 0);
}

static int cmp_stable(const struct cand *a, const struct cand *b)
{
    if (a->cls != b->cls)
        return a->cls < b->cls ? -1 : 1;
    if (a->f->refusals != b->f->refusals)
        return a->f->refusals < b->f->refusals ? -1 : 1;
    {
        int r = cmp_freq_desc(a->f->freq, b->f->freq);

        if (r)
            return r;
    }
    return a->f->cpu < b->f->cpu ? -1 : (a->f->cpu > b->f->cpu ? 1 : 0);
}

static int cmp_low(const struct cand *a, const struct cand *b)
{
    if (a->cls != b->cls)
        return a->cls < b->cls ? -1 : 1;
    if (a->f->refusals != b->f->refusals)
        return a->f->refusals < b->f->refusals ? -1 : 1;
    return a->f->cpu < b->f->cpu ? -1 : (a->f->cpu > b->f->cpu ? 1 : 0);
}

/* Deterministic insertion sort; the comparators end in the CPU id, so the
 * order is total. */
static void sort_cand(struct cand *v, int n, int (*cmp)(const struct cand *, const struct cand *))
{
    int i;

    for (i = 1; i < n; i++) {
        struct cand x = v[i];
        int j = i - 1;

        while (j >= 0 && cmp(&v[j], &x) > 0) {
            v[j + 1] = v[j];
            j--;
        }
        v[j + 1] = x;
    }
}

static const struct cpu_fact *find_fact(const struct cand *v, int n, int cpu)
{
    int i;

    for (i = 0; i < n; i++)
        if (v[i].f->cpu == cpu)
            return v[i].f;
    return NULL;
}

static void add_mask(int *mask, int *n_mask, int cpu)
{
    if (*n_mask >= CPU_ALLOC_MAX_CPUS)
        return;
    mask[(*n_mask)++] = cpu;
}

static int in_list(const int *list, int n, int cpu)
{
    int i;

    if (list == NULL)
        return 0;
    for (i = 0; i < n; i++)
        if (list[i] == cpu)
            return 1;
    return 0;
}

/* The class limit each role may fall back to: the timing roles S0/S1, the
 * lockers S0-S2, the logger/leak any (they are followed and report). */
static int role_class_limit(int role)
{
    switch (role) {
    case CPU_ALLOC_ROLE_VICTIM:
    case CPU_ALLOC_ROLE_GATE:
    case CPU_ALLOC_ROLE_CRASH:
    case CPU_ALLOC_ROLE_WAKE:
        return CLS_S1;
    case CPU_ALLOC_ROLE_LOCKER:
        return CLS_S2;
    default: /* LOGGER, LEAK */
        return CLS_S3;
    }
}

static int (*role_cmp(int role))(const struct cand *, const struct cand *)
{
    switch (role) {
    case CPU_ALLOC_ROLE_VICTIM:
    case CPU_ALLOC_ROLE_GATE:
    case CPU_ALLOC_ROLE_CRASH:
        return cmp_fast;
    case CPU_ALLOC_ROLE_LOCKER:
    case CPU_ALLOC_ROLE_WAKE:
        return cmp_low;
    default: /* LOGGER, LEAK */
        return cmp_stable;
    }
}

static int role_fail(int role)
{
    switch (role) {
    case CPU_ALLOC_ROLE_VICTIM:
        return CPU_ALLOC_E_VICTIM;
    case CPU_ALLOC_ROLE_GATE:
    case CPU_ALLOC_ROLE_CRASH:
        return CPU_ALLOC_E_TRIGGER;
    default:
        return CPU_ALLOC_E_NO_CPU;
    }
}

int cpu_alloc_fallback(const struct cpu_fact *facts, int n, int role,
                       const int *avoid, int n_avoid,
                       const int *taken, int n_taken)
{
    struct cand c[CPU_ALLOC_MAX_CPUS];
    int (*cmp)(const struct cand *, const struct cand *);
    int n_c = 0;
    int limit;
    int i;

    if (role < CPU_ALLOC_ROLE_VICTIM || role > CPU_ALLOC_ROLE_LEAK || facts == NULL || n <= 0)
        return CPU_ALLOC_E_NO_CPU;
    limit = role_class_limit(role);
    cmp = role_cmp(role);
    for (i = 0; i < n && n_c < CPU_ALLOC_MAX_CPUS; i++) {
        if (!verified(&facts[i]))
            continue;
        if (cpu_class(&facts[i]) > limit)
            continue;
        if (in_list(avoid, n_avoid, facts[i].cpu) || in_list(taken, n_taken, facts[i].cpu))
            continue;
        c[n_c].f = &facts[i];
        c[n_c].cls = cpu_class(&facts[i]);
        n_c++;
    }
    if (n_c == 0)
        return role_fail(role);
    sort_cand(c, n_c, cmp);
    return c[0].f->cpu;
}

int cpu_alloc_class(const struct cpu_fact *f)
{
    return f == NULL ? CLS_S3 : cpu_class(f);
}

int cpu_alloc(const struct cpu_fact *facts, int n, int trigger, struct cpu_plan *out)
{
    struct cand all[CPU_ALLOC_MAX_CPUS];
    struct cand order[CPU_ALLOC_MAX_CPUS];
    int claimed[CPU_ALLOC_MAX_CPUS];
    int n_all = 0;
    int victim = -1, logger = -1;
    const struct cpu_fact *log_fact;
    int i;

    if (out == NULL)
        return CPU_ALLOC_E_NO_CPU;
    memset(out, 0, sizeof(*out));
    out->victim = -1;
    out->logger = -1;
    out->gate = -1;
    out->crash = -1;
    out->wake = -1;
    out->leader = -1;
    out->sentinel = -1;
    memset(claimed, 0, sizeof(claimed));

    if (facts == NULL || n <= 0)
        return CPU_ALLOC_E_NO_CPU;
    for (i = 0; i < n && n_all < CPU_ALLOC_MAX_CPUS; i++) {
        if (!verified(&facts[i]))
            continue;
        all[n_all].f = &facts[i];
        all[n_all].cls = cpu_class(&facts[i]);
        n_all++;
    }
    if (n_all == 0)
        return CPU_ALLOC_E_NO_CPU;

    /* victim: the fastest stable CPU */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_fast);
    for (i = 0; i < n_all; i++) {
        if (order[i].cls <= CLS_S1) {
            victim = order[i].f->cpu;
            break;
        }
    }
    if (victim < 0)
        return CPU_ALLOC_E_VICTIM;
    out->victim = victim;
    claimed[victim] = 1;

    /* logger: the most stable remaining CPU */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_stable);
    for (i = 0; i < n_all; i++) {
        if (order[i].f->cpu != victim) {
            logger = order[i].f->cpu;
            break;
        }
    }
    if (logger < 0)
        return CPU_ALLOC_E_LOGGER;
    out->logger = logger;
    claimed[logger] = 1;
    log_fact = find_fact(all, n_all, logger);
    if (log_fact == NULL)
        return CPU_ALLOC_E_LOGGER;

    /* lockers: up to three stable non-victim CPUs, low IDs first */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_low);
    out->n_locker_cpu = 0;
    for (i = 0; i < n_all && out->n_locker_cpu < CPU_ALLOC_LOCKERS; i++) {
        int cpu = order[i].f->cpu;

        if (cpu == victim || cpu == logger)
            continue;
        out->locker_cpu[out->n_locker_cpu++] = cpu;
    }
    if (out->n_locker_cpu == 0) {
        out->locker_cpu[0] = logger;
        out->n_locker_cpu = 1;
    }
    for (i = 0; i < CPU_ALLOC_LOCKERS; i++)
        out->locker_slot[i] = out->locker_cpu[i % out->n_locker_cpu];
    for (i = 0; i < out->n_locker_cpu; i++)
        claimed[out->locker_cpu[i]] = 1;

    /* gate and crasher: the fastest free stable CPUs, else share the logger */
    if (trigger == CPU_ALLOC_TRIGGER_CORE_STATE) {
        int n_free = 0;
        int gate, crash;

        for (i = 0; i < n_all; i++) {
            if (all[i].cls <= CLS_S1 && !claimed[all[i].f->cpu])
                order[n_free++] = all[i];
        }
        sort_cand(order, n_free, cmp_fast);
        gate = n_free > 0 ? order[0].f->cpu : logger;
        if (n_free > 1)
            crash = order[1].f->cpu;
        else if (cpu_class(log_fact) <= CLS_S1)
            crash = logger;
        else
            crash = gate;
        if ((gate == logger || crash == logger) && cpu_class(log_fact) > CLS_S1)
            return CPU_ALLOC_E_TRIGGER;
        out->gate = gate;
        out->crash = crash;
        claimed[gate] = 1;
        claimed[crash] = 1;
    }

    /* wake: the low-ID stable CPU that is free, else the logger */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_low);
    out->wake = logger;
    for (i = 0; i < n_all; i++) {
        if (order[i].cls <= CLS_S1 && !claimed[order[i].f->cpu]) {
            out->wake = order[i].f->cpu;
            break;
        }
    }

    /* leak mask: the most stable CPUs excluding the logger (the victim may
     * be the first member; that is the current leak-child placement) */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_stable);
    out->n_leak = 0;
    for (i = 0; i < n_all && out->n_leak < CPU_ALLOC_LEAK_MASK_MAX; i++)
        if (order[i].f->cpu != logger)
            out->leak_mask[out->n_leak++] = order[i].f->cpu;

    /* early spray: the verified CPUs outside every role; if none, every
     * non-victim CPU */
    out->n_early = 0;
    for (i = 0; i < n_all; i++) {
        int cpu = all[i].f->cpu;
        int used = cpu == victim || cpu == logger;

        if (cpu == out->gate || cpu == out->crash)
            used = 1;
        for (int k = 0; k < out->n_locker_cpu; k++)
            if (out->locker_cpu[k] == cpu)
                used = 1;
        if (!used)
            add_mask(out->early_spray, &out->n_early, cpu);
    }
    if (out->n_early == 0) {
        for (i = 0; i < n_all; i++)
            if (all[i].f->cpu != victim)
                add_mask(out->early_spray, &out->n_early, all[i].f->cpu);
    }

    out->n_after = 0;
    for (i = 0; i < n_all; i++)
        add_mask(out->after_spray, &out->n_after, all[i].f->cpu);

    out->leader = victim;
    out->sentinel = out->locker_cpu[0];
    return CPU_ALLOC_OK;
}

/* The carrier placement (compat and native). The waiter and consumer are
 * always distinct and every role is restricted to class <= S1 (no refusals,
 * not paused, not the prime trap). The driver takes a third distinct stable CPU
 * when one exists; with only two stable CPUs it shares the consumer's -- a
 * wake there can delay the walk but cannot overwrite the waiter's stamp. The
 * waiter is never shared. The caller logs driver == consumer. E_COMPAT means
 * fewer than two distinct stable CPUs. */
int cpu_alloc_carrier(const struct cpu_fact *facts, int n, struct cpu_carrier_plan *out)
{
    struct cand all[CPU_ALLOC_MAX_CPUS];
    struct cand order[CPU_ALLOC_MAX_CPUS];
    int n_all = 0;
    int i;

    if (out == NULL)
        return CPU_ALLOC_E_NO_CPU;
    out->waiter = -1;
    out->consumer = -1;
    out->driver = -1;
    if (facts == NULL || n <= 0)
        return CPU_ALLOC_E_NO_CPU;
    for (i = 0; i < n && n_all < CPU_ALLOC_MAX_CPUS; i++) {
        if (!verified(&facts[i]))
            continue;
        all[n_all].f = &facts[i];
        all[n_all].cls = cpu_class(&facts[i]);
        n_all++;
    }
    if (n_all == 0)
        return CPU_ALLOC_E_NO_CPU;

    /* waiter: the most stable CPU -- it holds the stamp and pays for any
     * preemption; fastest among equals (rank_stable) */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_stable);
    for (i = 0; i < n_all; i++) {
        if (order[i].cls <= CLS_S1) {
            out->waiter = order[i].f->cpu;
            break;
        }
    }
    if (out->waiter < 0)
        return CPU_ALLOC_E_CARRIER;

    /* consumer: the fastest remaining stable CPU -- it has to close the
     * copy-to-walk window (rank_fast within the stable set) */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_fast);
    for (i = 0; i < n_all; i++) {
        if (order[i].cls <= CLS_S1 && order[i].f->cpu != out->waiter) {
            out->consumer = order[i].f->cpu;
            break;
        }
    }
    if (out->consumer < 0)
        return CPU_ALLOC_E_CARRIER;

    /* driver: a third distinct stable CPU for the helper's main/owner when one
     * exists. With only two stable CPUs the driver shares the consumer -- a
     * wake there can delay the walk but cannot overwrite the waiter's stamp;
     * the waiter (the measured clobber) is never shared. The caller logs the
     * degradation (driver == consumer). */
    memcpy(order, all, sizeof(order));
    sort_cand(order, n_all, cmp_low);
    for (i = 0; i < n_all; i++) {
        if (order[i].cls <= CLS_S1 && order[i].f->cpu != out->waiter &&
            order[i].f->cpu != out->consumer) {
            out->driver = order[i].f->cpu;
            break;
        }
    }
    if (out->driver < 0)
        out->driver = out->consumer;

    return CPU_ALLOC_OK;
}

const char *cpu_alloc_status_name(int status)
{
    switch (status) {
    case CPU_ALLOC_OK:
        return "ok";
    case CPU_ALLOC_E_NO_CPU:
        return "no verified cpu";
    case CPU_ALLOC_E_VICTIM:
        return "no stable victim";
    case CPU_ALLOC_E_LOGGER:
        return "no logger cpu";
    case CPU_ALLOC_E_TRIGGER:
        return "no stable gate/crasher";
    case CPU_ALLOC_E_CARRIER:
        return "no stable carrier pair";
    default:
        return "unknown";
    }
}
