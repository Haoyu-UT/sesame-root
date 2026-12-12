/* SPDX-License-Identifier: MIT
 *
 * The shared CPU placement model (see support/cpu_alloc.h). The rules are
 * data: one struct pinning_request per requester. The two runtime objects are
 * a factful status (the census) and a layout (the planned and actual masks).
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

/* PIN_SLOW: the most stable class, then the slowest core.  The gate walks its
 * fragmented range while holding the mmap write lock, so a slower core buys a
 * longer hold (a little cluster is ~1 us per VMA, a gold core ~10x less when
 * it is at its maximum frequency). */
static int cmp_slow(const struct cand *a, const struct cand *b)
{
    if (a->cls != b->cls)
        return a->cls < b->cls ? -1 : 1;
    if (a->f->refusals != b->f->refusals)
        return a->f->refusals < b->f->refusals ? -1 : 1;
    {
        int r = cmp_freq_desc(b->f->freq, a->f->freq);

        if (r)
            return r;
    }
    return a->f->cpu < b->f->cpu ? -1 : (a->f->cpu > b->f->cpu ? 1 : 0);
}

static int (*rank_cmp(int rank))(const struct cand *, const struct cand *)
{
    switch (rank) {
    case PIN_STABLE:
        return cmp_stable;
    case PIN_LOW:
        return cmp_low;
    case PIN_SLOW:
        return cmp_slow;
    default:
        return cmp_fast;
    }
}

static void sort_cand(struct cand *v, int n,
                      int (*cmp)(const struct cand *, const struct cand *))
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

static int mask_first(unsigned m)
{
    int i;

    for (i = 0; i < CPU_ALLOC_MAX_CPUS; i++)
        if (m & (1u << i))
            return i;
    return -1;
}

static unsigned mask_bit(int cpu)
{
    return (cpu >= 0 && cpu < CPU_ALLOC_MAX_CPUS) ? (1u << cpu) : 0u;
}

static int name_in(const char *const *names, unsigned n, const char *name)
{
    unsigned i;

    if (names == NULL || name == NULL)
        return 0;
    for (i = 0; i < n; i++)
        if (names[i] != NULL && strcmp(names[i], name) == 0)
            return 1;
    return 0;
}

static int req_index(const struct pinning_request *reqs, int n,
                     const char *name)
{
    int i;

    if (name == NULL)
        return -1;
    for (i = 0; i < n; i++)
        if (reqs[i].name != NULL && strcmp(reqs[i].name, name) == 0)
            return i;
    return -1;
}

/* The relation is checked both ways: a conflict declared in either row keeps
 * the two requests apart, so the table does not need to repeat it. */
static int req_conflicts(const struct pinning_request *reqs, int a, int b)
{
    return name_in(reqs[a].conflict, reqs[a].n_conflict, reqs[b].name) ||
           name_in(reqs[b].conflict, reqs[b].n_conflict, reqs[a].name);
}

/* The terminal share is directional: only the requester's may_share row
 * admits the other request's CPU. */
static int req_shares(const struct pinning_request *reqs, int a, int b)
{
    return name_in(reqs[a].may_share, reqs[a].n_share, reqs[b].name);
}

static unsigned actual_load(const struct pinning_layout *l, int i)
{
    return __atomic_load_n(&l->actual[i], __ATOMIC_RELAXED);
}

static const struct cpu_fact *fact_cpu(const struct cpu_status *st, int cpu)
{
    int i;

    for (i = 0; i < st->n; i++)
        if (st->cpu[i].cpu == cpu)
            return &st->cpu[i];
    return NULL;
}

static unsigned verified_mask(const struct cpu_status *st)
{
    unsigned m = 0;
    int i;

    for (i = 0; i < st->n; i++)
        if (verified(&st->cpu[i]))
            m |= mask_bit(st->cpu[i].cpu);
    return m;
}

/* The CPUs this request may use for a fresh placement: verified, within the
 * class limit, not held by a conflicting request (planned and, for the
 * runtime fallback, actual), and not the call-time avoid CPU. */
static unsigned eligible_mask(const struct cpu_status *st,
                              const struct pinning_request *reqs, int n_req,
                              const struct pinning_layout *l, int i,
                              int include_actual, int avoid_cpu)
{
    const struct pinning_request *r = &reqs[i];
    unsigned m = 0;
    int c, j;

    for (c = 0; c < st->n; c++) {
        const int id = st->cpu[c].cpu;
        int bad = 0;

        if (!verified(&st->cpu[c]))
            continue;
        if (cpu_class(&st->cpu[c]) > r->cls_max)
            continue;
        if (id == avoid_cpu)
            continue;
        for (j = 0; j < n_req; j++) {
            unsigned held;

            if (j == i || !(l->active & (1u << j)))
                continue;
            /* A mask/set is a view, not a held CPU; only the exact/attached
             * requests reserve their planned CPU. */
            held = (reqs[j].shape == PIN_EXACT ||
                    reqs[j].shape == PIN_ATTACHED) ? l->planned[j] : 0u;
            if (include_actual)
                held |= actual_load(l, j);
            if (!(held & mask_bit(id)))
                continue;
            if (req_conflicts(reqs, i, j)) {
                bad = 1;
                break;
            }
        }
        if (!bad)
            m |= mask_bit(id);
    }
    return m;
}

/* The best `count` CPUs of `m` by the request's rank (all of m for a set). */
static unsigned best_mask(const struct cpu_status *st, unsigned m, int count,
                          int rank)
{
    struct cand order[CPU_ALLOC_MAX_CPUS];
    unsigned out = 0;
    int n = 0;
    int i;

    for (i = 0; i < st->n; i++)
        if (m & mask_bit(st->cpu[i].cpu)) {
            order[n].f = &st->cpu[i];
            order[n].cls = cpu_class(&st->cpu[i]);
            n++;
        }
    sort_cand(order, n, rank_cmp(rank));
    if (count <= 0 || count > n)
        count = n;
    for (i = 0; i < count; i++)
        out |= mask_bit(order[i].f->cpu);
    return out;
}

static int class_of_mask(const struct cpu_status *st, unsigned m)
{
    const struct cpu_fact *f = fact_cpu(st, mask_first(m));

    return f == NULL ? CLS_S3 : cpu_class(f);
}

static int table_valid(const struct pinning_request *reqs, int n_req)
{
    int i, j;

    if (reqs == NULL || n_req <= 0 || n_req > CPU_ALLOC_MAX_REQUESTS)
        return 0;
    for (i = 0; i < n_req; i++) {
        const struct pinning_request *r = &reqs[i];
        unsigned k;

        if (r->name == NULL || r->shape > PIN_ATTACHED ||
            r->cls_max > CLS_S3 || r->count > CPU_ALLOC_MAX_CPUS ||
            r->stage_first > r->stage_last ||
            r->stage_last >= CPU_ALLOC_MAX_STAGES)
            return 0;
        for (j = 0; j < i; j++)
            if (strcmp(reqs[j].name, r->name) == 0)
                return 0;
        for (k = 0; k < r->n_conflict; k++)
            if (req_index(reqs, n_req, r->conflict[k]) < 0 ||
                strcmp(r->conflict[k], r->name) == 0)
                return 0;
        for (k = 0; k < r->n_share; k++)
            if (req_index(reqs, n_req, r->may_share[k]) < 0 ||
                strcmp(r->may_share[k], r->name) == 0)
                return 0;
        if (r->shape == PIN_ATTACHED &&
            req_index(reqs, n_req, r->attach) < 0)
            return 0;
        if (r->empty_except != NULL &&
            req_index(reqs, n_req, r->empty_except) < 0)
            return 0;
    }
    return 1;
}

int pinning_plan(const struct cpu_status *st,
                 const struct pinning_request *reqs, int n_req,
                 struct pinning_layout *out)
{
    int rc = pinning_init(out, reqs, n_req);
    int i;

    if (rc != CPU_ALLOC_OK)
        return rc;
    for (i = 0; i < n_req; i++)
        out->active |= 1u << i;
    return pinning_plan_active(out, st);
}

int pinning_init(struct pinning_layout *l,
                 const struct pinning_request *reqs, int n_req)
{
    if (l == NULL || !table_valid(reqs, n_req))
        return CPU_ALLOC_E_REQUEST;
    memset(l, 0, sizeof(*l));
    l->req = reqs;
    l->n_req = n_req;
    return CPU_ALLOC_OK;
}

int pinning_activate(struct pinning_layout *l, const char *name)
{
    int req = pinning_find(l, name);

    if (req < 0)
        return CPU_ALLOC_E_REQUEST;
    l->active |= 1u << req;
    return req;
}

int pinning_deactivate(struct pinning_layout *l, int req)
{
    if (l == NULL || req < 0 || req >= l->n_req)
        return CPU_ALLOC_E_REQUEST;
    l->active &= ~(1u << req);
    l->planned[req] = 0;
    l->actual[req] = 0;
    return CPU_ALLOC_OK;
}

int pinning_plan_active(struct pinning_layout *l, const struct cpu_status *st)
{
    int i;

    if (l == NULL || st == NULL || verified_mask(st) == 0)
        return CPU_ALLOC_E_NO_CPU;
    for (i = 0; i < l->n_req; i++) {
        const struct pinning_request *r = &l->req[i];
        unsigned m = 0;

        if (!(l->active & (1u << i)))
            continue;
        if (l->actual[i] != 0) /* already pinned: its CPU stays reserved */
            continue;
        if (r->shape == PIN_ATTACHED) {
            int a = req_index(l->req, l->n_req, r->attach);

            if (a < 0 || !(l->active & (1u << a)) || l->planned[a] == 0)
                return CPU_ALLOC_E_REQUEST;
            l->planned[i] = mask_bit(mask_first(l->planned[a]));
            continue;
        }
        m = eligible_mask(st, l->req, l->n_req, l, i, 0, -1);
        if (m == 0) {
            unsigned k;

            for (k = 0; k < r->n_share; k++) {
                int p = req_index(l->req, l->n_req, r->may_share[k]);

                if (p < 0 || !(l->active & (1u << p)) || l->planned[p] == 0)
                    continue;
                if (class_of_mask(st, l->planned[p]) > r->cls_max)
                    continue;
                m = mask_bit(mask_first(l->planned[p]));
                break;
            }
        }
        if (m == 0 && r->empty_except != NULL) {
            int x = req_index(l->req, l->n_req, r->empty_except);

            if (x >= 0 && (l->active & (1u << x)))
                m = verified_mask(st) & ~l->planned[x];
        }
        if (m == 0)
            return r->fail;
        if (r->shape == PIN_SET)
            l->planned[i] = m;
        else
            l->planned[i] = best_mask(st, m, r->count, r->rank);
        if (l->planned[i] == 0)
            return r->fail;
    }
    return CPU_ALLOC_OK;
}

int pinning_plan_new(struct pinning_layout *l, const struct cpu_status *st)
{
    int i;

    if (l == NULL || st == NULL)
        return CPU_ALLOC_E_NO_CPU;
    for (i = 0; i < l->n_req; i++) {
        const struct pinning_request *r = &l->req[i];
        unsigned m;

        if (!(l->active & (1u << i)) || l->planned[i] != 0 ||
            l->actual[i] != 0)
            continue;
        if (r->shape == PIN_ATTACHED) {
            int a = req_index(l->req, l->n_req, r->attach);

            if (a < 0 || !(l->active & (1u << a)) || l->planned[a] == 0)
                return CPU_ALLOC_E_REQUEST;
            l->planned[i] = mask_bit(mask_first(l->planned[a]));
            continue;
        }
        m = eligible_mask(st, l->req, l->n_req, l, i, 0, -1);
        if (m == 0) {
            unsigned k;

            for (k = 0; k < r->n_share; k++) {
                int p = req_index(l->req, l->n_req, r->may_share[k]);

                if (p < 0 || !(l->active & (1u << p)) || l->planned[p] == 0)
                    continue;
                if (class_of_mask(st, l->planned[p]) > r->cls_max)
                    continue;
                m = mask_bit(mask_first(l->planned[p]));
                break;
            }
        }
        if (m == 0 && r->empty_except != NULL) {
            int x = req_index(l->req, l->n_req, r->empty_except);

            if (x >= 0 && (l->active & (1u << x)))
                m = verified_mask(st) & ~l->planned[x];
        }
        if (m == 0)
            return r->fail;
        l->planned[i] = (r->shape == PIN_SET) ? m
                                              : best_mask(st, m, r->count,
                                                          r->rank);
        if (l->planned[i] == 0)
            return r->fail;
    }
    return CPU_ALLOC_OK;
}

int pinning_plan_timeline(const struct cpu_status *st,
                          const struct pinning_request *reqs, int n_req,
                          int n_stages, struct pinning_layout *stages)
{
    struct pinning_layout cur;
    int rc;
    int s;
    int i;

    if (stages == NULL || n_stages <= 0 || n_stages > CPU_ALLOC_MAX_STAGES)
        return CPU_ALLOC_E_REQUEST;
    rc = pinning_init(&cur, reqs, n_req);
    if (rc != CPU_ALLOC_OK)
        return rc;
    for (s = 0; s < n_stages; s++) {
        for (i = 0; i < n_req; i++) {
            if (!(cur.active & (1u << i)))
                continue;
            /* An ended request frees its CPU; a continuing one keeps its
             * planned CPU (pinning_plan_new skips it). */
            if (reqs[i].stage_last < s)
                (void)pinning_deactivate(&cur, i);
        }
        for (i = 0; i < n_req; i++)
            if (reqs[i].stage_first <= s && s <= reqs[i].stage_last)
                cur.active |= 1u << i;
        rc = pinning_plan_new(&cur, st);
        if (rc != CPU_ALLOC_OK)
            return rc;
        stages[s] = cur;
    }
    return CPU_ALLOC_OK;
}

int pinning_pin(struct pinning_layout *l, const struct cpu_status *st,
                int req, int cpu)
{
    const struct pinning_request *r;
    unsigned bit;
    int j;

    if (l == NULL || st == NULL || req < 0 || req >= l->n_req ||
        !(l->active & (1u << req)) ||
        cpu < 0 || cpu >= CPU_ALLOC_MAX_CPUS || fact_cpu(st, cpu) == NULL)
        return CPU_ALLOC_E_REQUEST;
    r = &l->req[req];
    if (!verified(fact_cpu(st, cpu)) ||
        cpu_class(fact_cpu(st, cpu)) > r->cls_max)
        return CPU_ALLOC_E_NO_CPU;
    bit = mask_bit(cpu);
    for (j = 0; j < l->n_req; j++) {
        unsigned held;

        if (j == req)
            continue;
        /* A mask/set is a view, not a held CPU. */
        held = (l->req[j].shape == PIN_EXACT ||
                l->req[j].shape == PIN_ATTACHED) ? l->planned[j] : 0u;
        held |= actual_load(l, j);
        if (!(held & bit))
            continue;
        if (req_conflicts(l->req, req, j) && !req_shares(l->req, req, j))
            return CPU_ALLOC_E_NO_CPU;
    }
    __atomic_fetch_or(&l->actual[req], bit, __ATOMIC_ACQ_REL);
    return CPU_ALLOC_OK;
}

int pinning_fallback(struct pinning_layout *l, const struct cpu_status *st,
                     int req, int avoid_cpu)
{
    const struct pinning_request *r;
    unsigned m;
    unsigned k;

    if (l == NULL || st == NULL || req < 0 || req >= l->n_req)
        return CPU_ALLOC_E_REQUEST;
    r = &l->req[req];
    m = eligible_mask(st, l->req, l->n_req, l, req, 1, avoid_cpu);
    if (m != 0)
        return mask_first(best_mask(st, m, 1, r->rank));
    for (k = 0; k < r->n_share; k++) {
        int p = req_index(l->req, l->n_req, r->may_share[k]);
        unsigned held;

        if (p < 0 || !(l->active & (1u << p)))
            continue;
        held = actual_load(l, p) ? actual_load(l, p) : l->planned[p];
        if (held == 0)
            continue;
        /* The share must not be the refused/paused CPU, and the partner's
         * CPU must still be verified. */
        if (held & mask_bit(avoid_cpu))
            continue;
        if (!verified(fact_cpu(st, mask_first(held))))
            continue;
        if (class_of_mask(st, held) > r->cls_max)
            continue;
        return mask_first(held);
    }
    return r->fail;
}

int pinning_shared_with(const struct pinning_layout *l, int req)
{
    unsigned k, mine;

    if (l == NULL || req < 0 || req >= l->n_req)
        return -1;
    mine = actual_load(l, req);
    for (k = 0; k < l->req[req].n_share; k++) {
        int p = req_index(l->req, l->n_req, l->req[req].may_share[k]);

        if (p >= 0 && p != req && (l->active & (1u << p)) &&
            (mine & actual_load(l, p)))
            return p;
    }
    return -1;
}

int pinning_find(const struct pinning_layout *l, const char *name)
{
    if (l == NULL)
        return -1;
    return req_index(l->req, l->n_req, name);
}

int pinning_planned_cpu(const struct pinning_layout *l, int req)
{
    if (l == NULL || req < 0 || req >= l->n_req)
        return -1;
    return mask_first(l->planned[req]);
}

int pinning_actual_cpu(const struct pinning_layout *l, int req)
{
    if (l == NULL || req < 0 || req >= l->n_req)
        return -1;
    return mask_first(actual_load(l, req));
}

unsigned pinning_mask(const struct pinning_layout *l, int req)
{
    if (l == NULL || req < 0 || req >= l->n_req)
        return 0;
    return l->planned[req];
}

int cpu_alloc_class(const struct cpu_fact *f)
{
    return f == NULL ? CLS_S3 : cpu_class(f);
}

/* --- the timer's request tables ---------------------------------------- */

static const char *const c_logger[] = { "victim", "gate", "crash", "locker", "wake" };
static const char *const c_gate_c[] = { "victim", "logger", "crash", "locker" };
static const char *const c_crash_c[] = { "victim", "logger", "gate", "locker" };
static const char *const c_locker_c[] = { "victim", "logger", "gate", "crash", "wake" };
static const char *const c_wake_c[] = { "victim", "logger", "gate", "crash", "locker" };
static const char *const c_leak_c[] = { "logger" };
static const char *const c_early_c[] = { "victim", "logger", "gate", "crash", "locker" };
static const char *const c_share_logger[] = { "logger" };
static const char *const c_sentinel_c[] = { "victim", "logger", "gate", "crash" };
static const char *const c_sentinel_s[] = { "locker", "logger" };
static const char *const c_leader_c[] = { "logger", "gate", "crash" };
static const char *const c_leader_s[] = { "locker" };

/* The core_state pipeline, in allocation priority order.  The stage interval
 * is [stage_first, stage_last]: 0 = startup, 1 = leak, 2 = plant.  The leak
 * and the wake are gone before the plant, so the plant reuses their CPUs. */
static const struct pinning_request timer_core[] = {
    { "victim", PIN_EXACT, 1, CLS_S1, PIN_FAST, CPU_ALLOC_E_VICTIM,
      NULL, 0, NULL, 0, NULL, NULL, 0, 2 },
    { "logger", PIN_EXACT, 1, CLS_S3, PIN_STABLE, CPU_ALLOC_E_LOGGER,
      c_logger, 5, NULL, 0, NULL, NULL, 0, 2 },
    /* Ordered release: the gate's first hold only has to keep the leader
     * visible until the parent's 'D' observation and the second gate's
     * request (the long C1 cover is the locker slot 0's second hold), so a
     * stable S0 CPU is enough -- the old slow rank stretched the hold for a
     * window the second hold now provides.  The crash's coredump prewait is
     * similarly covered by the second hold, so it no longer needs the
     * fastest eligible CPU; the S1 ceiling stays as the liveness floor. */
    { "gate", PIN_EXACT, 1, CLS_S0, PIN_STABLE, CPU_ALLOC_E_TRIGGER,
      c_gate_c, 4, NULL, 0, NULL, NULL, 2, 2 },
    { "crash", PIN_EXACT, 1, CLS_S1, PIN_LOW, CPU_ALLOC_E_TRIGGER,
      c_crash_c, 4, c_share_logger, 1, NULL, NULL, 2, 2 },
    { "locker", PIN_EXACT, 3, CLS_S2, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      c_locker_c, 5, c_share_logger, 1, NULL, NULL, 2, 2 },
    { "wake", PIN_EXACT, 1, CLS_S1, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      c_wake_c, 5, c_share_logger, 1, NULL, NULL, 1, 1 },
    { "leak", PIN_MASK, 3, CLS_S3, PIN_STABLE, CPU_ALLOC_E_NO_CPU,
      c_leak_c, 1, NULL, 0, NULL, NULL, 1, 1 },
    { "early-spray", PIN_SET, 0, CLS_S3, PIN_FAST, CPU_ALLOC_E_NO_CPU,
      c_early_c, 5, NULL, 0, NULL, "victim", 2, 2 },
    { "after-spray", PIN_SET, 0, CLS_S3, PIN_FAST, CPU_ALLOC_E_NO_CPU,
      NULL, 0, NULL, 0, NULL, NULL, 2, 2 },
    { "sentinel", PIN_ATTACHED, 1, CLS_S2, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      c_sentinel_c, 4, c_sentinel_s, 2, "locker", NULL, 2, 2 },
    { "leader", PIN_ATTACHED, 1, CLS_S2, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      c_leader_c, 3, c_leader_s, 1, "victim", NULL, 2, 2 },
};

/* The killable trigger: the ordered release's gate, no crasher.
 *
 * The gate's class floor is S1, not the core_state row's S0: on rigs whose
 * vendor core_ctl is active on every CPU (the 13T: S1 needed, S3 paused, no
 * S0 at all) an S0 ceiling would leave the gate with no eligible CPU.  S1 is
 * the same liveness floor the killable victim uses -- the cores the
 * controller keeps because it needs them.  PIN_STABLE still prefers S0 where
 * it exists (the diting/Xiaomi class the pauser cannot touch). */
static const char *const k_logger[] = { "victim", "gate", "locker", "wake" };
static const char *const k_gate_c[] = { "victim", "logger", "locker" };
static const char *const k_locker_c[] = { "victim", "logger", "gate", "wake" };
static const char *const k_wake_c[] = { "victim", "logger", "gate", "locker" };
static const char *const k_early_c[] = { "victim", "logger", "gate", "locker" };
static const char *const k_sentinel_c[] = { "victim", "logger", "gate" };
static const char *const k_leader_c[] = { "logger", "gate" };

static const struct pinning_request timer_killable[] = {
    { "victim", PIN_EXACT, 1, CLS_S1, PIN_FAST, CPU_ALLOC_E_VICTIM,
      NULL, 0, NULL, 0, NULL, NULL, 0, 2 },
    { "logger", PIN_EXACT, 1, CLS_S3, PIN_STABLE, CPU_ALLOC_E_LOGGER,
      k_logger, 4, NULL, 0, NULL, NULL, 0, 2 },
    /* The ordered release's first hold: a stable CPU, allocated before the
     * lockers (whose slot 0 requests the second hold on the parent's 'D'
     * observation).  The gate only has to keep the leader visible until the
     * second-hold request; the second hold is the cover. */
    { "gate", PIN_EXACT, 1, CLS_S1, PIN_STABLE, CPU_ALLOC_E_TRIGGER,
      k_gate_c, 3, NULL, 0, NULL, NULL, 2, 2 },
    { "locker", PIN_EXACT, 3, CLS_S2, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      k_locker_c, 4, c_share_logger, 1, NULL, NULL, 2, 2 },
    { "wake", PIN_EXACT, 1, CLS_S1, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      k_wake_c, 4, c_share_logger, 1, NULL, NULL, 1, 1 },
    { "leak", PIN_MASK, 3, CLS_S3, PIN_STABLE, CPU_ALLOC_E_NO_CPU,
      c_leak_c, 1, NULL, 0, NULL, NULL, 1, 1 },
    { "early-spray", PIN_SET, 0, CLS_S3, PIN_FAST, CPU_ALLOC_E_NO_CPU,
      k_early_c, 4, NULL, 0, NULL, "victim", 2, 2 },
    { "after-spray", PIN_SET, 0, CLS_S3, PIN_FAST, CPU_ALLOC_E_NO_CPU,
      NULL, 0, NULL, 0, NULL, NULL, 2, 2 },
    { "sentinel", PIN_ATTACHED, 1, CLS_S2, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      k_sentinel_c, 3, c_sentinel_s, 2, "locker", NULL, 2, 2 },
    { "leader", PIN_ATTACHED, 1, CLS_S2, PIN_LOW, CPU_ALLOC_E_NO_CPU,
      k_leader_c, 2, c_leader_s, 1, "victim", NULL, 2, 2 },
};

int cpu_timer_layout_init(struct pinning_layout *l, int trigger)
{
    if (trigger == CPU_ALLOC_TRIGGER_KILLABLE)
        return pinning_init(l, timer_killable,
                            (int)(sizeof(timer_killable) /
                                  sizeof(timer_killable[0])));
    return pinning_init(l, timer_core,
                        (int)(sizeof(timer_core) / sizeof(timer_core[0])));
}

int cpu_timer_plan(const struct cpu_status *st, int trigger,
                   struct pinning_layout *out)
{
    if (trigger == CPU_ALLOC_TRIGGER_KILLABLE)
        return pinning_plan(st, timer_killable,
                            (int)(sizeof(timer_killable) /
                                  sizeof(timer_killable[0])), out);
    return pinning_plan(st, timer_core,
                        (int)(sizeof(timer_core) / sizeof(timer_core[0])),
                        out);
}

/* --- the carrier placement --------------------------------------------- */

static const char *const w_consumer_c[] = { "waiter" };
static const char *const w_driver_c[] = { "waiter", "consumer" };
static const char *const w_driver_s[] = { "consumer" };

static const struct pinning_request carrier_requests[] = {
    { "waiter", PIN_EXACT, 1, CLS_S1, PIN_STABLE, CPU_ALLOC_E_CARRIER,
      NULL, 0, NULL, 0, NULL, NULL, 0, 0 },
    { "consumer", PIN_EXACT, 1, CLS_S1, PIN_FAST, CPU_ALLOC_E_CARRIER,
      w_consumer_c, 1, NULL, 0, NULL, NULL, 0, 0 },
    { "driver", PIN_EXACT, 1, CLS_S1, PIN_LOW, CPU_ALLOC_E_CARRIER,
      w_driver_c, 2, w_driver_s, 1, NULL, NULL, 0, 0 },
};

int cpu_alloc_carrier(const struct cpu_fact *facts, int n,
                      struct cpu_carrier_plan *out)
{
    struct cpu_status st;
    struct pinning_layout l;
    int rc;
    int i;

    if (out == NULL)
        return CPU_ALLOC_E_NO_CPU;
    out->waiter = -1;
    out->consumer = -1;
    out->driver = -1;
    if (facts == NULL || n <= 0)
        return CPU_ALLOC_E_NO_CPU;
    memset(&st, 0, sizeof(st));
    for (i = 0; i < n && i < CPU_ALLOC_MAX_CPUS; i++)
        st.cpu[i] = facts[i];
    st.n = i;
    rc = pinning_plan(&st, carrier_requests,
                      (int)(sizeof(carrier_requests) /
                            sizeof(carrier_requests[0])), &l);
    out->waiter = pinning_planned_cpu(
        &l, pinning_find(&l, "waiter"));
    out->consumer = pinning_planned_cpu(
        &l, pinning_find(&l, "consumer"));
    out->driver = pinning_planned_cpu(
        &l, pinning_find(&l, "driver"));
    return rc == CPU_ALLOC_OK ? CPU_ALLOC_OK : CPU_ALLOC_E_CARRIER;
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
    case CPU_ALLOC_E_REQUEST:
        return "bad request table";
    default:
        return "unknown";
    }
}
