/* SPDX-License-Identifier: MIT
 *
 * Host test for the shared CPU placement model (support/cpu_alloc.c).
 * The timer vectors are the ones in docs/analysis/timer-cpu-allocation-spec.md
 * §6; the carrier vectors are carrier-cpu-placement-spec.md §3.6.
 */
#include "support/cpu_alloc.h"

#include <cstdio>
#include <cstring>

namespace {

int g_checks = 0;
int g_failed = 0;

void expect_int(const char *what, int got, int want) {
    ++g_checks;
    if (got != want) {
        std::printf("FAIL %s: got %d want %d\n", what, got, want);
        ++g_failed;
    }
}

void expect_mask(const char *what, unsigned got, unsigned want) {
    ++g_checks;
    if (got != want) {
        std::printf("FAIL %s: got 0x%x want 0x%x\n", what, got, want);
        ++g_failed;
    }
}

void expect_cpu(const char *what, const pinning_layout &l, const char *name, int want) {
    const int req = pinning_find(&l, name);
    if (req < 0) {
        ++g_checks;
        std::printf("FAIL %s: request %s missing\n", what, name);
        ++g_failed;
        return;
    }
    expect_int(what, pinning_planned_cpu(&l, req), want);
}

void expect_planned_mask(const char *what, const pinning_layout &l, const char *name,
                         int want) {
    const int req = pinning_find(&l, name);
    if (req < 0) {
        ++g_checks;
        std::printf("FAIL %s: request %s missing\n", what, name);
        ++g_failed;
        return;
    }
    expect_mask(what, pinning_mask(&l, req), static_cast<unsigned>(want));
}

/* A fact with probe_ok derived from the census (a refusal means the exact
 * probe failed). The controller is present unless present == 0. */
cpu_fact fact(int cpu, unsigned long freq, int enable, int mn, int mx, int act, int need,
              int paused, int probes, int refusals, int present = 1) {
    cpu_fact f{};
    f.cpu = cpu;
    f.allowed = 1;
    f.probe_ok = (probes > 0 && refusals == 0) ? 1 : 0;
    f.freq = freq;
    f.ctl_present = present;
    f.ctl_enable = enable;
    f.ctl_min = mn;
    f.ctl_max = mx;
    f.ctl_active = act;
    f.ctl_need = need;
    f.ctl_paused = paused;
    f.probes = probes;
    f.refusals = refusals;
    return f;
}

cpu_status status_of(const cpu_fact *f, int n) {
    cpu_status st{};
    std::memcpy(st.cpu, f, sizeof(cpu_fact) * static_cast<size_t>(n));
    st.n = n;
    return st;
}

int plan(cpu_status &st, int trigger, pinning_layout &l) {
    return cpu_timer_plan(&st, trigger, &l);
}

template <typename... A> unsigned mask_of(A... cpus) {
    return ((1u << static_cast<int>(cpus)) | ...);
}

/* V1 — diting 8 CPUs, stock pauser: little 0-3 S0, gold 4/6 S1, 5/7 paused
 * and refused. */
void test_v1() {
    cpu_fact f[8] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(2, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(3, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(5, 2745600, 1, 2, 3, 2, 2, 1, 16, 9),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(7, 3187200, 1, 0, 1, 0, 0, 1, 16, 9),
    };
    cpu_status st = status_of(f, 8);
    pinning_layout l{};
    expect_int("V1 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);
    expect_cpu("V1 victim", l, "victim", 4);
    expect_cpu("V1 logger", l, "logger", 0);
    expect_cpu("V1 gate", l, "gate", 1);
    expect_cpu("V1 crash", l, "crash", 2);
    expect_planned_mask("V1 locker", l, "locker", static_cast<int>(mask_of(3, 6)));
    expect_cpu("V1 wake", l, "wake", 0);
    expect_planned_mask("V1 leak", l, "leak", static_cast<int>(mask_of(1, 2, 3)));
    expect_planned_mask("V1 early", l, "early-spray",
                        static_cast<int>(mask_of(0, 1, 2, 3, 6)));
    expect_planned_mask("V1 after", l, "after-spray",
                        static_cast<int>(mask_of(0, 1, 2, 3, 4, 6)));
    expect_cpu("V1 sentinel", l, "sentinel", 3);
    expect_cpu("V1 leader", l, "leader", 4);
}

/* V2 — diting 8 CPUs, hold 4,7: every CPU S0, the prime fastest. */
void test_v2() {
    cpu_fact f[8] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(2, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(3, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(5, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(7, 3187200, 1, 1, 1, 1, 1, 0, 16, 0),
    };
    cpu_status st = status_of(f, 8);
    pinning_layout l{};
    expect_int("V2 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);
    expect_cpu("V2 victim", l, "victim", 7);
    expect_cpu("V2 logger", l, "logger", 4);
    expect_cpu("V2 gate", l, "gate", 5);
    expect_cpu("V2 crash", l, "crash", 0);
    expect_planned_mask("V2 locker", l, "locker", static_cast<int>(mask_of(1, 2, 3)));
    expect_cpu("V2 wake", l, "wake", 6);
    expect_planned_mask("V2 leak", l, "leak", static_cast<int>(mask_of(7, 5, 6)));
    expect_planned_mask("V2 early", l, "early-spray", static_cast<int>(mask_of(6)));
    expect_cpu("V2 sentinel", l, "sentinel", 1);
}

/* V3 — 4 CPUs {0,1,4,6}, held: the measured 4-core layout. */
void test_v3_held() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
    };
    cpu_status st = status_of(f, 4);
    pinning_layout l{};
    expect_int("V3 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);
    expect_cpu("V3 victim", l, "victim", 4);
    expect_cpu("V3 logger", l, "logger", 6);
    expect_cpu("V3 gate", l, "gate", 0);
    expect_cpu("V3 crash", l, "crash", 1);
    expect_planned_mask("V3 locker", l, "locker", static_cast<int>(mask_of(6)));
    expect_cpu("V3 wake", l, "wake", 6);
    expect_planned_mask("V3 leak", l, "leak", static_cast<int>(mask_of(4, 0, 1)));
    expect_planned_mask("V3 early", l, "early-spray",
                        static_cast<int>(mask_of(0, 1, 6)));
    expect_cpu("V3 sentinel", l, "sentinel", 6);
}

/* V3b — 4 CPUs {0,1,4,6}, no hold: the little is S0, the gold S1. */
void test_v3_unheld() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    cpu_status st = status_of(f, 4);
    pinning_layout l{};
    expect_int("V3b rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);
    expect_cpu("V3b victim", l, "victim", 4);
    expect_cpu("V3b logger", l, "logger", 0);
    expect_cpu("V3b gate", l, "gate", 1);
    expect_cpu("V3b crash", l, "crash", 6);
    expect_planned_mask("V3b locker", l, "locker", static_cast<int>(mask_of(0)));
    expect_cpu("V3b wake", l, "wake", 0);
    expect_planned_mask("V3b leak", l, "leak", static_cast<int>(mask_of(1, 4, 6)));
    expect_planned_mask("V3b early", l, "early-spray",
                        static_cast<int>(mask_of(0, 1, 6)));
}

/* V4 — 2 CPUs {0,1}: the hypothesis row, not a support claim. */
void test_v4() {
    cpu_fact f[2] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2745600, 1, 1, 1, 1, 1, 0, 16, 0),
    };
    cpu_status st = status_of(f, 2);
    pinning_layout l{};
    /* The gate requires an S0 CPU distinct from the victim and the logger;
     * with only two CPUs there is none, so the plan fails closed. */
    expect_int("V4 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l),
               CPU_ALLOC_E_TRIGGER);
    expect_cpu("V4 victim", l, "victim", 1);
    expect_cpu("V4 logger", l, "logger", 0);
    expect_cpu("V4 gate", l, "gate", -1);
    expect_cpu("V4 crash", l, "crash", -1);
    expect_planned_mask("V4 locker", l, "locker", 0);
    expect_cpu("V4 wake", l, "wake", -1);
    expect_planned_mask("V4 leak", l, "leak", 0);
}

/* V5 — every verified CPU is S3 (probe ok, census refusals): no victim. */
void test_v5_all_s3() {
    cpu_fact f[4];
    for (int i = 0; i < 4; ++i) {
        f[i] = fact(i, 2016000, 1, 2, 3, 2, 2, 0, 16, 9);
        f[i].probe_ok = 1; /* the exact probe succeeded; the census refused */
    }
    cpu_status st = status_of(f, 4);
    pinning_layout l{};
    expect_int("V5 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_E_VICTIM);
}

/* V6 — controller absent: the census alone; 5 and 7 refused are excluded. */
void test_v6_no_controller() {
    cpu_fact f[8];
    for (int i = 0; i < 8; ++i) {
        const unsigned long freq = i == 7 ? 3187200UL : (i >= 4 ? 2745600UL : 2016000UL);
        const int refusals = (i == 5 || i == 7) ? 9 : 0;
        f[i] = fact(i, freq, 0, 0, 0, 0, 0, 0, 16, refusals, 0);
    }
    cpu_status st = status_of(f, 8);
    pinning_layout l{};
    expect_int("V6 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);
    expect_cpu("V6 victim", l, "victim", 4);
    expect_cpu("V6 logger", l, "logger", 6);
    expect_cpu("V6 gate", l, "gate", 0);
    expect_cpu("V6 crash", l, "crash", 1);
    const int after = pinning_find(&l, "after-spray");
    const unsigned m = pinning_mask(&l, after);
    ++g_checks;
    if (m & (mask_of(5) | mask_of(7))) {
        std::printf("FAIL V6: refused CPU in the verified set\n");
        ++g_failed;
    }
}

/* V7 — HONOR 400 (build 1033's census): little 0-3 S0, big 4-6 S2, 7 S3.
 * The timing group must get three distinct stable CPUs; the lockers move to
 * the S2 cluster and never take the S3 prime. */
void test_v7_honor() {
    cpu_fact f[8] = {
        fact(0, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(1, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(2, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(3, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(4, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(5, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(6, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(7, 2630400, 1, 0, 1, 1, 0, 0, 16, 0),
    };
    cpu_status st = status_of(f, 8);
    pinning_layout l{};
    expect_int("V7 rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);
    expect_cpu("V7 victim", l, "victim", 0);
    expect_cpu("V7 logger", l, "logger", 1);
    expect_cpu("V7 gate", l, "gate", 2);
    expect_cpu("V7 crash", l, "crash", 3);
    expect_int("V7 timing distinct",
               (pinning_planned_cpu(&l, pinning_find(&l, "victim")) !=
                pinning_planned_cpu(&l, pinning_find(&l, "gate"))) &&
                   (pinning_planned_cpu(&l, pinning_find(&l, "gate")) !=
                    pinning_planned_cpu(&l, pinning_find(&l, "crash"))) &&
                   (pinning_planned_cpu(&l, pinning_find(&l, "victim")) !=
                    pinning_planned_cpu(&l, pinning_find(&l, "crash"))),
               1);
    expect_planned_mask("V7 locker", l, "locker", static_cast<int>(mask_of(4, 5, 6)));
    expect_cpu("V7 wake", l, "wake", 1);
    expect_planned_mask("V7 leak", l, "leak", static_cast<int>(mask_of(0, 2, 3)));
    expect_planned_mask("V7 early", l, "early-spray", static_cast<int>(mask_of(7)));
    expect_planned_mask("V7 after", l, "after-spray",
                        static_cast<int>(mask_of(0, 1, 2, 3, 4, 5, 6, 7)));
    expect_cpu("V7 sentinel", l, "sentinel", 4);
}

int fact_pos(const cpu_status &st, int cpu) {
    for (int i = 0; i < st.n; ++i)
        if (st.cpu[i].cpu == cpu) return i;
    return -1;
}

int name_in(const char *const *names, unsigned n, const char *name) {
    for (unsigned i = 0; i < n; ++i)
        if (names[i] != nullptr && std::strcmp(names[i], name) == 0) return 1;
    return 0;
}

/* A required fallback CPU must not sit on a conflicting request's planned or
 * actual CPU unless the requester's may_share admits it. */
int conflict_hit(const pinning_layout &l, int req, int cpu) {
    const unsigned bit = 1u << cpu;
    const pinning_request *r = &l.req[req];

    for (int j = 0; j < l.n_req; ++j) {
        const pinning_request *o = &l.req[j];
        if (j == req || !(l.active & (1u << j))) continue;
        /* A mask/set is a view, not a held CPU. */
        unsigned held = (o->shape == PIN_EXACT || o->shape == PIN_ATTACHED)
                            ? l.planned[j]
                            : 0u;
        held |= l.actual[j];
        if (!(held & bit)) continue;
        const int conflict = name_in(r->conflict, r->n_conflict, o->name) ||
                             name_in(o->conflict, o->n_conflict, r->name);
        const int share = name_in(r->may_share, r->n_share, o->name);
        if (conflict && !share) return 1;
    }
    return 0;
}

/* Pause each request's planned CPU, force the fallback, then unpause it: the
 * replacement must be a different, verified CPU within the request's class
 * and not a conflicting placement (a may_share partner is allowed). */
void test_pause_fallback() {
    cpu_fact f[8] = {
        fact(0, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(1, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(2, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(3, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(4, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(5, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(6, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(7, 2630400, 1, 0, 1, 1, 0, 0, 16, 0),
    };
    cpu_status st = status_of(f, 8);
    pinning_layout init{};
    expect_int("PF init", cpu_timer_layout_init(&init, CPU_ALLOC_TRIGGER_CORE_STATE),
               CPU_ALLOC_OK);
    pinning_layout s[3]{};
    expect_int("PF timeline",
               pinning_plan_timeline(&st, init.req, init.n_req, 3, s),
               CPU_ALLOC_OK);

    /* Each request in its own lifetime. Pause its planned CPU, fall back,
     * unpause. The wake's share was the paused logger -> it takes 3; the
     * gate has no share and fails closed; the crash's rank pick is the
     * replacement (its terminal share is the logger); the victim has no
     * share. */
    struct {
        const char *name;
        int stage;
        int want;
    } cases[] = {
        {"wake", 1, 3},
        {"victim", 2, CPU_ALLOC_E_VICTIM},
        {"logger", 2, 7},
        {"gate", 2, CPU_ALLOC_E_TRIGGER},
        {"crash", 2, 1},
        {"locker", 2, 5},
        {"sentinel", 2, 5},
        {"leader", 2, 4},
    };

    for (auto &c : cases) {
        pinning_layout &l = s[c.stage];
        const int req = pinning_find(&l, c.name);
        const int cpu = pinning_planned_cpu(&l, req);
        const int pos = fact_pos(st, cpu);
        expect_int("PF planned cpu present", pos >= 0, 1);
        cpu_fact saved = st.cpu[pos];
        st.cpu[pos].probe_ok = 0;
        st.cpu[pos].refusals = 1;
        st.cpu[pos].ctl_paused = 1;
        const int fb = pinning_fallback(&l, &st, req, cpu);
        st.cpu[pos] = saved; /* unpause right after this request */
        char what[96];
        std::snprintf(what, sizeof(what), "PF %s", c.name);
        expect_int(what, fb, c.want);
        if (fb >= 0) {
            const int fpos = fact_pos(st, fb);
            std::snprintf(what, sizeof(what), "PF %s != paused", c.name);
            expect_int(what, fb != cpu, 1);
            std::snprintf(what, sizeof(what), "PF %s verified", c.name);
            expect_int(what, st.cpu[fpos].allowed && st.cpu[fpos].probe_ok &&
                                  st.cpu[fpos].probes > 0, 1);
            std::snprintf(what, sizeof(what), "PF %s class", c.name);
            expect_int(what, cpu_alloc_class(&st.cpu[fpos]) <= l.req[req].cls_max,
                       1);
            std::snprintf(what, sizeof(what), "PF %s no conflict", c.name);
            expect_int(what, conflict_hit(l, req, fb), 0);
        }
    }
}

/* The time-expanded plan: the leak/wake interval ends before the plant, so
 * the plant reuses their CPUs. On the HONOR the wake's 2 becomes the gate's. */
void test_timeline() {
    cpu_fact f[8] = {
        fact(0, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(1, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(2, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(3, 1804800, 0, 1, 4, 4, 0, 0, 16, 0),
        fact(4, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(5, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(6, 2400000, 1, 2, 3, 3, 0, 0, 16, 0),
        fact(7, 2630400, 1, 0, 1, 1, 0, 0, 16, 0),
    };
    cpu_status st = status_of(f, 8);
    pinning_layout init{};
    expect_int("TL init", cpu_timer_layout_init(&init, CPU_ALLOC_TRIGGER_CORE_STATE),
               CPU_ALLOC_OK);
    pinning_layout s[3]{};
    expect_int("TL rc",
               pinning_plan_timeline(&st, init.req, init.n_req, 3, s),
               CPU_ALLOC_OK);
    /* Stage 0: startup. */
    expect_cpu("TL s0 victim", s[0], "victim", 0);
    expect_cpu("TL s0 logger", s[0], "logger", 1);
    expect_int("TL s0 gate inactive",
               pinning_planned_cpu(&s[0], pinning_find(&s[0], "gate")), -1);
    /* Stage 1: the leak/wake interval. The wake takes 2. */
    expect_cpu("TL s1 wake", s[1], "wake", 2);
    expect_planned_mask("TL s1 leak", s[1], "leak",
                        static_cast<int>(mask_of(0, 2, 3)));
    /* Stage 2: the leak/wake are gone; the plant reuses 2 (gate) and 3. */
    expect_int("TL s2 leak gone",
               pinning_planned_cpu(&s[2], pinning_find(&s[2], "leak")), -1);
    expect_cpu("TL s2 gate", s[2], "gate", 2);
    expect_cpu("TL s2 crash", s[2], "crash", 3);
    expect_int("TL s2 timing distinct",
               (pinning_planned_cpu(&s[2], pinning_find(&s[2], "victim")) !=
                pinning_planned_cpu(&s[2], pinning_find(&s[2], "gate"))) &&
                   (pinning_planned_cpu(&s[2], pinning_find(&s[2], "gate")) !=
                    pinning_planned_cpu(&s[2], pinning_find(&s[2], "crash"))),
               1);
    expect_planned_mask("TL s2 locker", s[2], "locker",
                        static_cast<int>(mask_of(4, 5, 6)));
}

/* The staged API: only the active requests consume or conflict CPUs, so a
 * later stage is not starved by requests that are not running yet. */
void test_staged() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    cpu_status st = status_of(f, 4);
    pinning_layout l{};
    expect_int("ST init",
               cpu_timer_layout_init(&l, CPU_ALLOC_TRIGGER_CORE_STATE),
               CPU_ALLOC_OK);
    expect_int("ST victim active", pinning_activate(&l, "victim") >= 0, 1);
    expect_int("ST logger active", pinning_activate(&l, "logger") >= 0, 1);
    expect_int("ST startup plan", pinning_plan_active(&l, &st), CPU_ALLOC_OK);
    expect_cpu("ST victim", l, "victim", 4);
    expect_cpu("ST logger", l, "logger", 0);
    expect_int("ST gate inactive",
               pinning_planned_cpu(&l, pinning_find(&l, "gate")), -1);
    /* The plant adds only the timing pair; the lockers and the leak are not
     * active and cannot starve it. */
    expect_int("ST gate active", pinning_activate(&l, "gate") >= 0, 1);
    expect_int("ST crash active", pinning_activate(&l, "crash") >= 0, 1);
    expect_int("ST plant plan", pinning_plan_active(&l, &st), CPU_ALLOC_OK);
    expect_cpu("ST gate", l, "gate", 1);
    expect_cpu("ST crash", l, "crash", 6);
    /* Retire the gate and add the wake: the gate's 1 is freed, the crash
     * (not pinned yet) re-plans onto it (rank_low keeps the S0 little), and
     * the wake takes the remaining 6 instead of sharing the logger. */
    const int gate = pinning_find(&l, "gate");
    expect_int("ST gate off", pinning_deactivate(&l, gate), CPU_ALLOC_OK);
    expect_int("ST wake active", pinning_activate(&l, "wake") >= 0, 1);
    expect_int("ST wake plan", pinning_plan_active(&l, &st), CPU_ALLOC_OK);
    expect_cpu("ST crash moves", l, "crash", 1);
    expect_cpu("ST wake", l, "wake", 6);
}

/* The killable trigger has the ordered-release gate and no crasher. */
void test_killable() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    cpu_status st = status_of(f, 4);
    pinning_layout l{};
    expect_int("K rc", plan(st, CPU_ALLOC_TRIGGER_KILLABLE, l), CPU_ALLOC_OK);
    expect_cpu("K victim", l, "victim", 4);
    /* The gate precedes the lockers and takes the other stable little; the
     * logger keeps 0 by the stable rank's cpu-id tiebreak. */
    expect_int("K gate present", pinning_find(&l, "gate") >= 0, 1);
    expect_cpu("K gate", l, "gate", 1);
    expect_int("K crash absent", pinning_find(&l, "crash"), -1);
}

/* The runtime fallback: the plan's CPUs are reserved, the terminal share is
 * the may_share row, and a refused role with no free CPU is the fail code. */
void test_fallback() {
    cpu_fact f[8] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(2, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(3, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(5, 2745600, 1, 2, 3, 2, 2, 1, 16, 9),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(7, 3187200, 1, 0, 1, 0, 0, 1, 16, 9),
    };
    cpu_status st = status_of(f, 8);
    pinning_layout l{};
    expect_int("FB plan rc", plan(st, CPU_ALLOC_TRIGGER_CORE_STATE, l), CPU_ALLOC_OK);

    /* The gate has no may_share and requires S0; its planned CPU refused and
     * the little fully planned, the fallback fails closed. */
    expect_int("FB gate fail",
               pinning_fallback(&l, &st, pinning_find(&l, "gate"), 1),
               CPU_ALLOC_E_TRIGGER);
    /* The crash's own planned 2 is refused: the terminal share is the
     * logger's planned 0. */
    expect_int("FB crash share",
               pinning_fallback(&l, &st, pinning_find(&l, "crash"), 2), 0);
    /* The victim has no share and every other stable CPU is planned: fail. */
    expect_int("FB victim fail",
               pinning_fallback(&l, &st, pinning_find(&l, "victim"), 4),
               CPU_ALLOC_E_VICTIM);
    /* The logger has no share and every other stable CPU is planned: fail. */
    expect_int("FB logger fail",
               pinning_fallback(&l, &st, pinning_find(&l, "logger"), 0),
               CPU_ALLOC_E_LOGGER);
    /* A fresh fallback does not take a future request's planned CPU: with its
     * own 2 refused, the crash must not return the gate's 1 (its conflict
     * includes the gate), and it may only reach the logger through may_share. */
    const int crash = pinning_find(&l, "crash");
    expect_int("FB crash not the gate", pinning_fallback(&l, &st, crash, 2) == 1, 0);
}

/* The compat carrier's fail-closed placement. */
void expect_compat(const char *what, const cpu_carrier_plan &p, int waiter, int consumer,
                   int driver) {
    expect_int(what, p.waiter, waiter);
    char key[96];
    std::snprintf(key, sizeof(key), "%s consumer", what);
    expect_int(key, p.consumer, consumer);
    std::snprintf(key, sizeof(key), "%s driver", what);
    expect_int(key, p.driver, driver);
}

void test_compat() {
    cpu_fact stock[8] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(2, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(3, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(5, 2745600, 1, 2, 3, 2, 2, 1, 16, 9),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(7, 3187200, 1, 0, 1, 0, 0, 1, 16, 9),
    };
    cpu_carrier_plan p{};
    expect_int("compat V1 rc", cpu_alloc_carrier(stock, 8, &p), CPU_ALLOC_OK);
    expect_compat("compat V1", p, 0, 4, 1);

    cpu_fact held8[8] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(2, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(3, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(5, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(7, 3187200, 1, 1, 1, 1, 1, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V2 rc", cpu_alloc_carrier(held8, 8, &p), CPU_ALLOC_OK);
    expect_compat("compat V2", p, 7, 4, 0);

    cpu_fact held4[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V3 rc", cpu_alloc_carrier(held4, 4, &p), CPU_ALLOC_OK);
    expect_compat("compat V3", p, 4, 6, 0);

    cpu_fact unheld4[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V3b rc", cpu_alloc_carrier(unheld4, 4, &p), CPU_ALLOC_OK);
    expect_compat("compat V3b", p, 0, 4, 1);

    cpu_fact two[2] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V4 rc", cpu_alloc_carrier(two, 2, &p), CPU_ALLOC_OK);
    expect_compat("compat V4", p, 0, 1, 1);

    cpu_fact refused3[3] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 1),
    };
    p = cpu_carrier_plan{};
    expect_int("compat refused rc", cpu_alloc_carrier(refused3, 3, &p), CPU_ALLOC_OK);
    expect_compat("compat refused", p, 0, 1, 1);

    cpu_fact single[2] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 1),
    };
    p = cpu_carrier_plan{};
    expect_int("compat single rc", cpu_alloc_carrier(single, 2, &p),
               CPU_ALLOC_E_CARRIER);
    expect_int("compat single waiter", p.waiter, 0);
    expect_int("compat single consumer", p.consumer, -1);
    expect_int("compat single driver", p.driver, -1);
}

} // namespace

int main() {
    test_v1();
    test_v2();
    test_v3_held();
    test_v3_unheld();
    test_v4();
    test_v5_all_s3();
    test_v6_no_controller();
    test_v7_honor();
    test_pause_fallback();
    test_timeline();
    test_staged();
    test_killable();
    test_fallback();
    test_compat();
    std::printf("cpu_alloc_test: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
