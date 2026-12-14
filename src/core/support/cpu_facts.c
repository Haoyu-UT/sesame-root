#define _GNU_SOURCE /* cpu_pin.h needs __USE_GNU for CPU_*/sched_* */
/* SPDX-License-Identifier: MIT
 *
 * The CPU facts gatherer shared by the timer route and the compat carrier.
 * See support/cpu_facts.h and docs/analysis/timer-cpu-allocation-spec.md.
 */
#include "support/cpu_facts.h"

#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "support/cpu_pin.h"

#define CORE_CTL_PATH "/sys/devices/system/cpu/cpu%d/core_ctl/"

static int read_int_file(const char *path)
{
    char line[64];
    FILE *f = fopen(path, "r");
    int v = -1;

    if (!f)
        return -1;
    if (fgets(line, sizeof(line), f) != NULL && sscanf(line, "%d", &v) != 1)
        v = -1;
    fclose(f);
    return v;
}

/* One core_ctl/global_state file: the per-CPU Paused / busy / not-preferred
 * flags, the cluster's Active/Need CPUs and its first CPU. */
static void read_global_state(struct cpu_fact *facts, int n, int cpu)
{
    char path[128], buf[8192];
    FILE *f;
    int cur = -1;
    char *p = buf;
    size_t got;

    snprintf(path, sizeof(path), CORE_CTL_PATH "global_state", cpu);
    f = fopen(path, "r");
    if (!f)
        return;
    got = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[got] = '\0';
    while (p != NULL && *p != '\0')
    {
        char *nl = strchr(p, '\n');
        char *q = p;

        if (nl != NULL)
            *nl = '\0';
        while (*q == ' ' || *q == '\t')
            q++;
        if (!strncmp(q, "CPU: ", 5))
            cur = atoi(q + 5);
        else if (!strncmp(q, "First CPU: ", 11) && cur >= 0 && cur < n)
        {
            facts[cur].ctl_present = 1;
            facts[cur].ctl_cluster = atoi(q + 11);
        }
        else if (cur >= 0 && cur < n)
        {
            if (!strncmp(q, "Paused: ", 8))
                facts[cur].ctl_paused = atoi(q + 8);
            else if (!strncmp(q, "Is busy: ", 9))
                facts[cur].ctl_busy = atoi(q + 9);
            else if (!strncmp(q, "Not preferred: ", 15))
                facts[cur].ctl_not_preferred = atoi(q + 15);
            else if (!strncmp(q, "Active CPUs: ", 13))
                facts[cur].ctl_active = atoi(q + 13);
            else if (!strncmp(q, "Need CPUs: ", 11))
                facts[cur].ctl_need = atoi(q + 11);
        }
        p = nl != NULL ? nl + 1 : NULL;
    }
}

/* The per-cluster min/max/enable live at the cluster's first CPU; copy them
 * to every member. A partially readable cluster is treated as absent (the
 * census then carries the class). */
static void read_core_ctl(struct cpu_fact *facts, int n)
{
    char path[128];

    for (int i = 0; i < n; i++)
        read_global_state(facts, n, facts[i].cpu);
    for (int i = 0; i < n; i++)
    {
        struct cpu_fact *f = &facts[i];

        if (!f->ctl_present || f->ctl_cluster != f->cpu)
            continue;
        snprintf(path, sizeof(path), CORE_CTL_PATH "min_cpus", f->cpu);
        f->ctl_min = read_int_file(path);
        snprintf(path, sizeof(path), CORE_CTL_PATH "max_cpus", f->cpu);
        f->ctl_max = read_int_file(path);
        snprintf(path, sizeof(path), CORE_CTL_PATH "enable", f->cpu);
        f->ctl_enable = read_int_file(path);
        if (f->ctl_min < 0 || f->ctl_max < 0 || f->ctl_enable < 0)
            f->ctl_present = 0;
    }
    for (int i = 0; i < n; i++)
    {
        struct cpu_fact *f = &facts[i];

        for (int j = 0; j < n; j++)
            if (f->ctl_cluster >= 0 && facts[j].cpu == f->ctl_cluster)
            {
                f->ctl_min = facts[j].ctl_min;
                f->ctl_max = facts[j].ctl_max;
                f->ctl_enable = facts[j].ctl_enable;
                if (!facts[j].ctl_present)
                    f->ctl_present = 0;
                break;
            }
    }
}

/* The availability census: the same exact single-CPU pin the roles use,
 * interleaved over census_rounds x census_gap_us. probe_ok is the first round;
 * the refusals are the measured availability. In PROBE mode the first round
 * also decides `allowed` (a CPU the cpuset, the active mask or AArch32 EL0
 * refuses is not part of the process's usable set). */
static void census_facts(struct cpu_fact *facts, int n, int allowed_mode,
                         int census_rounds, int census_gap_us)
{
    cpu_set_t saved;
    int saved_ok = cpu_pin_read_mask(&saved);
    int rounds = census_rounds > 0 ? census_rounds : 1;

    for (int r = 0; r < rounds; r++)
    {
        for (int i = 0; i < n; i++)
        {
            struct cpu_fact *f = &facts[i];
            struct cpu_pin_result pr;
            int ok;

            if (allowed_mode == CPU_FACTS_ALLOWED_MASK && !f->allowed)
                continue;
            if (allowed_mode == CPU_FACTS_ALLOWED_PROBE && r > 0 && !f->allowed)
                continue;
            pr = cpu_pin_exact(f->cpu);
            ok = (pr.set_ok && pr.exact) ? 1 : 0;
            if (r == 0)
            {
                if (allowed_mode == CPU_FACTS_ALLOWED_PROBE)
                    f->allowed = ok;
                f->probe_ok = ok;
            }
            if (!ok)
                f->refusals++;
            f->probes++;
        }
        if (r + 1 < rounds && census_gap_us > 0)
            usleep((useconds_t)census_gap_us);
    }
    if (saved_ok)
        (void) sched_setaffinity(0, sizeof(saved), &saved);
}

/* A fingerprint over the ctl fields the class reads, for the stability pair.
 * active/need are included, so a resize in either direction is detected. */
static unsigned long ctl_fingerprint(const struct cpu_fact *facts, int n)
{
    unsigned long h = 1469598103934665603UL;
    int i, j;

    for (i = 0; i < n; i++)
    {
        const struct cpu_fact *f = &facts[i];
        const int v[7] = {
            f->ctl_present, f->ctl_enable, f->ctl_min, f->ctl_max,
            f->ctl_active, f->ctl_need, f->ctl_paused,
        };

        for (j = 0; j < 7; j++)
            h = (h ^ (unsigned long)(v[j] & 0xff)) * 1099511628211UL;
    }
    return h;
}

int cpu_facts_gather(struct cpu_fact *facts, int max_cpus, int allowed_mode,
                     int census_rounds, int census_gap_us)
{
    cpu_set_t set;
    int mask_ok;

    if (facts == NULL || max_cpus <= 0)
        return 0;
    memset(facts, 0, sizeof(*facts) * (size_t)max_cpus);
    for (int c = 0; c < max_cpus; c++)
    {
        facts[c].cpu = c;
        facts[c].ctl_cluster = -1;
    }
    mask_ok = cpu_pin_read_mask(&set);
    if (allowed_mode == CPU_FACTS_ALLOWED_MASK)
        for (int c = 0; c < max_cpus; c++)
            facts[c].allowed = (mask_ok && CPU_ISSET(c, &set)) ? 1 : 0;
    for (int c = 0; c < max_cpus; c++)
        if (allowed_mode == CPU_FACTS_ALLOWED_PROBE || facts[c].allowed)
            facts[c].freq = (unsigned long)cpu_pin_max_khz(c);

    /* The census is the first load this process applies; the class is the
     * controller's state after it, not the idle snapshot before it. */
    census_facts(facts, max_cpus, allowed_mode, census_rounds, census_gap_us);
    read_core_ctl(facts, max_cpus);

    /* A resize in progress is not a fact to plan on: require two consecutive
     * agreeing samples (up to CPU_FACTS_CTL_SAMPLES, 10 ms apart). The last
     * sample is the class; ctl_changed records that the controller moved. */
    {
        unsigned long prev = ctl_fingerprint(facts, max_cpus);
        int samples = 1;
        int changed = 0;

        for (int s = 1; s < CPU_FACTS_CTL_SAMPLES; s++)
        {
            unsigned long cur;

            usleep((useconds_t)CPU_FACTS_CTL_GAP_US);
            read_core_ctl(facts, max_cpus);
            samples++;
            cur = ctl_fingerprint(facts, max_cpus);
            if (cur == prev)
                break;
            changed = 1;
            prev = cur;
        }
        for (int c = 0; c < max_cpus; c++)
        {
            facts[c].ctl_samples = samples;
            facts[c].ctl_changed = changed;
        }
    }
    return max_cpus;
}
