/* SPDX-License-Identifier: MIT
 *
 * Host test for the shared CPU allocator (support/cpu_alloc.c). The timer
 * vectors are the ones in docs/analysis/timer-cpu-allocation-spec.md §6; the
 * compat vectors are docs/analysis/carrier-cpu-placement-spec.md §3.6. V2 and
 * V3 are the measured 8-core and 4-core layouts.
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

void expect_mask(const char *what, const int *got, int n_got, const int *want, int n_want) {
    ++g_checks;
    if (n_got != n_want || (n_got > 0 && std::memcmp(got, want,
                                                     static_cast<size_t>(n_got) * sizeof(int)) != 0)) {
        std::printf("FAIL %s: got [", what);
        for (int i = 0; i < n_got; ++i) std::printf("%s%d", i ? "," : "", got[i]);
        std::printf("] want [");
        for (int i = 0; i < n_want; ++i) std::printf("%s%d", i ? "," : "", want[i]);
        std::printf("]\n");
        ++g_failed;
    }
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
    cpu_plan p{};
    const int rc = cpu_alloc(f, 8, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V1 rc", rc, CPU_ALLOC_OK);
    expect_int("V1 victim", p.victim, 4);
    expect_int("V1 logger", p.logger, 0);
    const int lockers[] = {1, 2, 3};
    expect_mask("V1 locker_cpu", p.locker_cpu, p.n_locker_cpu, lockers, 3);
    const int slots[] = {1, 2, 3};
    expect_mask("V1 locker_slot", p.locker_slot, 3, slots, 3);
    expect_int("V1 gate", p.gate, 6);
    expect_int("V1 crash", p.crash, 0);
    expect_int("V1 wake", p.wake, 0);
    const int leak[] = {1, 2, 3};
    expect_mask("V1 leak", p.leak_mask, p.n_leak, leak, 3);
    const int early[] = {0, 1, 2, 3, 6};
    expect_mask("V1 early", p.early_spray, p.n_early, early, 5);
    const int after[] = {0, 1, 2, 3, 4, 6};
    expect_mask("V1 after", p.after_spray, p.n_after, after, 6);
    expect_int("V1 sentinel", p.sentinel, 1);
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
    cpu_plan p{};
    const int rc = cpu_alloc(f, 8, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V2 rc", rc, CPU_ALLOC_OK);
    expect_int("V2 victim", p.victim, 7);
    expect_int("V2 logger", p.logger, 4);
    const int lockers[] = {0, 1, 2};
    expect_mask("V2 locker_cpu", p.locker_cpu, p.n_locker_cpu, lockers, 3);
    expect_int("V2 gate", p.gate, 5);
    expect_int("V2 crash", p.crash, 6);
    expect_int("V2 wake", p.wake, 3);
    const int leak[] = {7, 5, 6};
    expect_mask("V2 leak", p.leak_mask, p.n_leak, leak, 3);
    const int early[] = {3};
    expect_mask("V2 early", p.early_spray, p.n_early, early, 1);
}

/* V3 — 4 CPUs {0,1,4,6}, held: the measured 4-core layout. */
void test_v3_held() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
    };
    cpu_plan p{};
    const int rc = cpu_alloc(f, 4, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V3 rc", rc, CPU_ALLOC_OK);
    expect_int("V3 victim", p.victim, 4);
    expect_int("V3 logger", p.logger, 6);
    const int lockers[] = {0, 1};
    expect_mask("V3 locker_cpu", p.locker_cpu, p.n_locker_cpu, lockers, 2);
    const int slots[] = {0, 1, 0};
    expect_mask("V3 locker_slot", p.locker_slot, 3, slots, 3);
    expect_int("V3 gate", p.gate, 6);
    expect_int("V3 crash", p.crash, 6);
    expect_int("V3 wake", p.wake, 6);
    const int leak[] = {4, 0, 1};
    expect_mask("V3 leak", p.leak_mask, p.n_leak, leak, 3);
    const int early[] = {0, 1, 6};
    expect_mask("V3 early", p.early_spray, p.n_early, early, 3);
}

/* V3b — 4 CPUs {0,1,4,6}, no hold: the little is S0, the gold S1. */
void test_v3_unheld() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    cpu_plan p{};
    const int rc = cpu_alloc(f, 4, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V3b rc", rc, CPU_ALLOC_OK);
    expect_int("V3b victim", p.victim, 4);
    expect_int("V3b logger", p.logger, 0);
    const int lockers[] = {1, 6};
    expect_mask("V3b locker_cpu", p.locker_cpu, p.n_locker_cpu, lockers, 2);
    const int slots[] = {1, 6, 1};
    expect_mask("V3b locker_slot", p.locker_slot, 3, slots, 3);
    expect_int("V3b gate", p.gate, 0);
    expect_int("V3b crash", p.crash, 0);
    expect_int("V3b wake", p.wake, 0);
    const int leak[] = {1, 4, 6};
    expect_mask("V3b leak", p.leak_mask, p.n_leak, leak, 3);
}

/* V4 — 2 CPUs {0,1}: the hypothesis row, not a support claim. */
void test_v4() {
    cpu_fact f[2] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2745600, 1, 1, 1, 1, 1, 0, 16, 0),
    };
    cpu_plan p{};
    const int rc = cpu_alloc(f, 2, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V4 rc", rc, CPU_ALLOC_OK);
    expect_int("V4 victim", p.victim, 1);
    expect_int("V4 logger", p.logger, 0);
    const int lockers[] = {0};
    expect_mask("V4 locker_cpu", p.locker_cpu, p.n_locker_cpu, lockers, 1);
    const int slots[] = {0, 0, 0};
    expect_mask("V4 locker_slot", p.locker_slot, 3, slots, 3);
    expect_int("V4 gate", p.gate, 0);
    expect_int("V4 crash", p.crash, 0);
    expect_int("V4 wake", p.wake, 0);
    const int leak[] = {1};
    expect_mask("V4 leak", p.leak_mask, p.n_leak, leak, 1);
}

/* V5 — every verified CPU is S3 (probe ok, census refusals): no victim. */
void test_v5_all_s3() {
    cpu_fact f[4];
    for (int i = 0; i < 4; ++i) {
        f[i] = fact(i, 2016000, 1, 2, 3, 2, 2, 0, 16, 9);
        f[i].probe_ok = 1; /* the exact probe succeeded; the census refused */
    }
    cpu_plan p{};
    const int rc = cpu_alloc(f, 4, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V5 rc", rc, CPU_ALLOC_E_VICTIM);
}

/* V6 — controller absent: the census alone; 5 and 7 refused are excluded. */
void test_v6_no_controller() {
    cpu_fact f[8];
    for (int i = 0; i < 8; ++i) {
        const unsigned long freq = i == 7 ? 3187200UL : (i >= 4 ? 2745600UL : 2016000UL);
        const int refusals = (i == 5 || i == 7) ? 9 : 0;
        f[i] = fact(i, freq, 0, 0, 0, 0, 0, 0, 16, refusals, 0);
    }
    cpu_plan p{};
    const int rc = cpu_alloc(f, 8, CPU_ALLOC_TRIGGER_CORE_STATE, &p);
    expect_int("V6 rc", rc, CPU_ALLOC_OK);
    expect_int("V6 victim", p.victim, 4);
    expect_int("V6 logger", p.logger, 6);
    expect_int("V6 gate", p.gate, 3);
    expect_int("V6 crash", p.crash, 6);
    /* 5 and 7 never appear in any plan member. */
    for (int i = 0; i < p.n_after; ++i)
        if (p.after_spray[i] == 5 || p.after_spray[i] == 7) {
            std::printf("FAIL V6: refused CPU %d in the verified set\n", p.after_spray[i]);
            ++g_failed;
        }
    ++g_checks;
}

/* The killable trigger has no gate or crasher. */
void test_killable() {
    cpu_fact f[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    cpu_plan p{};
    const int rc = cpu_alloc(f, 4, CPU_ALLOC_TRIGGER_KILLABLE, &p);
    expect_int("K rc", rc, CPU_ALLOC_OK);
    expect_int("K victim", p.victim, 4);
    expect_int("K gate", p.gate, -1);
    expect_int("K crash", p.crash, -1);
}

/* The runtime fallback: a refined plan CPU is refused at pin time; the role
 * rank, its class limit, the avoid set and the other roles' actuals decide
 * the replacement. */
void test_fallback() {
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
    cpu_fact held4[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
    };
    const int victim = 4;
    const int taken_gold[] = {4};
    const int taken_victim_logger[] = {4, 6};
    const int gate_avoid[] = {4, 0};
    const int gate_taken[] = {1, 2, 3, 6};
    const int logger_refused[] = {0};
    const int logger_taken[] = {6};
    const int leak_avoid[] = {0};

    /* The logger's planned CPU 0 is refused: the caller passes it in taken,
     * and the next stable CPU is 1 (not the victim 4, not the refused 0). */
    expect_int("FB logger", cpu_alloc_fallback(stock, 8, CPU_ALLOC_ROLE_LOGGER,
                                               &victim, 1, logger_refused, 1), 1);
    /* The victim 4 is refused: the fastest remaining S0/S1 is the gold 6. */
    expect_int("FB victim", cpu_alloc_fallback(stock, 8, CPU_ALLOC_ROLE_VICTIM,
                                               nullptr, 0, taken_gold, 1), 6);
    /* Both gold CPUs are gone: the victim falls to a little S0 (the spec's
     * S0/S1 limit; a timing risk the caller may choose to fail on). */
    expect_int("FB victim little", cpu_alloc_fallback(stock, 8, CPU_ALLOC_ROLE_VICTIM,
                                                      nullptr, 0, taken_victim_logger, 2), 0);
    /* No S0/S1 left for the gate: the role failure, so the caller shares the
     * logger. */
    expect_int("FB gate none", cpu_alloc_fallback(stock, 8, CPU_ALLOC_ROLE_GATE,
                                                  gate_avoid, 2, gate_taken, 4),
               CPU_ALLOC_E_TRIGGER);
    expect_int("FB wake none", cpu_alloc_fallback(stock, 8, CPU_ALLOC_ROLE_WAKE,
                                                  gate_avoid, 2, gate_taken, 4),
               CPU_ALLOC_E_NO_CPU);
    /* 4 cores: the logger's 6 refused; the S0 little 0 wins over the victim 4. */
    expect_int("FB 4c logger", cpu_alloc_fallback(held4, 4, CPU_ALLOC_ROLE_LOGGER,
                                                  &victim, 1, logger_taken, 1), 0);
    /* The locker's 6 refused; the low-ID S0 little 0 wins. */
    expect_int("FB 4c locker", cpu_alloc_fallback(held4, 4, CPU_ALLOC_ROLE_LOCKER,
                                                  &victim, 1, logger_taken, 1), 0);
    /* The leak mask excludes the logger; the first stable CPU is 1. */
    expect_int("FB leak", cpu_alloc_fallback(stock, 8, CPU_ALLOC_ROLE_LEAK,
                                             leak_avoid, 1, nullptr, 0), 1);
}

/* The compat carrier's fail-closed placement (support/cpu_alloc.h). */
void expect_compat(const char *what, const cpu_carrier_plan &p, int waiter, int consumer,
                   int driver) {
    expect_int(what, p.waiter, waiter);
    /* one message is enough for the failure report; the other two follow */
    char key[96];
    std::snprintf(key, sizeof(key), "%s consumer", what);
    expect_int(key, p.consumer, consumer);
    std::snprintf(key, sizeof(key), "%s driver", what);
    expect_int(key, p.driver, driver);
}

void test_compat() {
    /* V1 stock: the most stable waiter (little S0), the fastest free stable
     * consumer (gold S1), the low-ID driver (little) -- the paused 5 and the
     * prime-trap 7 are never picked. */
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

    /* V2 held 4,7: every CPU S0; the prime 7 wins the stable rank on freq,
     * the next-fastest 4 is the consumer, the low-ID 0 the driver. */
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

    /* V3 held 4 cores {0,1,4,6}: 4,6,0. */
    cpu_fact held4[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
        fact(6, 2745600, 1, 3, 3, 3, 3, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V3 rc", cpu_alloc_carrier(held4, 4, &p), CPU_ALLOC_OK);
    expect_compat("compat V3", p, 4, 6, 0);

    /* V3b unheld: the little S0 waiter beats the gold S1 (0,4,1). */
    cpu_fact unheld4[4] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
        fact(6, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V3b rc", cpu_alloc_carrier(unheld4, 4, &p), CPU_ALLOC_OK);
    expect_compat("compat V3b", p, 0, 4, 1);

    /* V4 two CPUs: the driver shares the consumer (never the waiter). */
    cpu_fact two[2] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2745600, 1, 2, 3, 2, 2, 0, 16, 0),
    };
    p = cpu_carrier_plan{};
    expect_int("compat V4 rc", cpu_alloc_carrier(two, 2, &p), CPU_ALLOC_OK);
    expect_compat("compat V4", p, 0, 1, 1);

    /* Three CPUs with one unverified: only two stable remain, so the same
     * degradation applies (the refused CPU is never eligible). */
    cpu_fact refused3[3] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(1, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 1),
    };
    p = cpu_carrier_plan{};
    expect_int("compat refused rc", cpu_alloc_carrier(refused3, 3, &p), CPU_ALLOC_OK);
    expect_compat("compat refused", p, 0, 1, 1);

    /* One stable CPU: no distinct pair, so the carrier refuses. */
    cpu_fact single[2] = {
        fact(0, 2016000, 0, 1, 4, 4, 4, 0, 16, 0),
        fact(4, 2745600, 1, 2, 3, 2, 2, 0, 16, 1),
    };
    p = cpu_carrier_plan{};
    expect_int("compat single rc", cpu_alloc_carrier(single, 2, &p), CPU_ALLOC_E_CARRIER);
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
    test_killable();
    test_fallback();
    test_compat();
    std::printf("cpu_alloc_test: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
