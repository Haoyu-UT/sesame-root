/* Host test for the shared guard neutralisation driver.
 *
 * Compiles core/guard/guard_driver.c unmodified and replaces the BPF/BTF
 * planner with scripted hd_* stubs.  The parent and child halves run on
 * opposite ends of the same two pipes, so the real message protocol,
 * auto-skip, NEED_KPTR, plan/retry and DONE paths are exercised without a
 * device or a real write primitive.
 */
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "guard/guard_driver.h"
#include "guard/hooks_defend.h"

namespace {
struct FakeTarget {
    uint64_t addr;
    const char *what;
};

std::mutex g_mu;
std::vector<FakeTarget> g_targets;
std::map<uint64_t, uint64_t> g_mem;
std::map<uint64_t, int> g_fail_write;
std::vector<uint64_t> g_writes;
int g_auto_enable = 1;
int g_discover_calls = 0;
int g_requires_kptr = 0;
int g_kptr_cleared = 0;
uint64_t g_kptr_addr = 0;
} // namespace

extern "C" int hd_auto_enable(const char *module_name, char *reason,
                              size_t reason_len)
{
    (void)module_name;
    std::lock_guard<std::mutex> lk(g_mu);
    if (reason && reason_len)
        std::snprintf(reason, reason_len, "%s",
                      g_auto_enable ? "armed" : "unarmed");
    return g_auto_enable;
}

extern "C" int hd_open(struct hd_ctx *ctx, char *err, size_t errlen)
{
    (void)ctx;
    if (err && errlen)
        err[0] = 0;
    return 0;
}

extern "C" void hd_close(struct hd_ctx *ctx)
{
    (void)ctx;
}

extern "C" void hd_set_log(struct hd_ctx *ctx, hd_log_fn fn, void *opaque)
{
    (void)ctx;
    (void)fn;
    (void)opaque;
}

extern "C" int hd_read64(struct hd_ctx *ctx, uint64_t addr, uint64_t *val)
{
    (void)ctx;
    std::lock_guard<std::mutex> lk(g_mu);
    std::map<uint64_t, uint64_t>::const_iterator it = g_mem.find(addr);

    if (it == g_mem.end())
        return -1;
    *val = it->second;
    return 0;
}

extern "C" int hd_lookup(struct hd_ctx *ctx, const char *name, uint64_t *addr)
{
    (void)ctx;
    std::lock_guard<std::mutex> lk(g_mu);

    if (std::strcmp(name, "modules") != 0)
        return -ENOENT;
    if (g_requires_kptr && !g_kptr_cleared)
        return -EPERM;
    if (addr)
        *addr = 0x1234;
    return 0;
}

extern "C" int hd_discover(struct hd_ctx *ctx, const char *module_name,
                           unsigned options, struct hd_targets *out, char *err,
                           size_t errlen)
{
    (void)ctx;
    (void)module_name;
    (void)options;
    std::lock_guard<std::mutex> lk(g_mu);

    g_discover_calls++;
    std::memset(out, 0, sizeof(*out));
    out->count = static_cast<int>(g_targets.size());
    if (out->count > HD_MAX_TARGETS)
        out->count = HD_MAX_TARGETS;
    for (int i = 0; i < out->count; i++) {
        out->v[i].addr = g_targets[static_cast<size_t>(i)].addr;
        std::snprintf(out->v[i].what, sizeof out->v[i].what, "%s",
                      g_targets[static_cast<size_t>(i)].what);
    }
    out->guard_kprobes = out->count;
    if (err && errlen)
        err[0] = 0;
    return 0;
}

extern "C" int hd_verify_zero(struct hd_ctx *ctx,
                              const struct hd_targets *targets, int *bad)
{
    (void)ctx;
    std::lock_guard<std::mutex> lk(g_mu);
    int n = 0;

    for (int i = 0; i < targets->count; i++) {
        std::map<uint64_t, uint64_t>::const_iterator it =
            g_mem.find(targets->v[i].addr);

        if (it == g_mem.end() || it->second != 0)
            n++;
    }
    if (bad)
        *bad = n;
    return n ? -1 : 0;
}

namespace {
int fake_write_zero(void *ctx, uint64_t addr, const char *what)
{
    (void)ctx;
    (void)what;
    std::lock_guard<std::mutex> lk(g_mu);

    g_writes.push_back(addr);
    std::map<uint64_t, int>::iterator fit = g_fail_write.find(addr);

    if (fit != g_fail_write.end() && fit->second > 0) {
        fit->second--;
        return -1;
    }
    if (g_kptr_addr && addr == g_kptr_addr) {
        g_kptr_cleared = 1;
        return 0;
    }
    std::map<uint64_t, uint64_t>::iterator it = g_mem.find(addr);

    if (it == g_mem.end())
        return -1;
    it->second = 0;
    return 0;
}

struct PairResult {
    int child_rc;
    int parent_rc;
};

PairResult run_pair(int auto_mode, uint64_t kptr_restrict, uint64_t slide,
                    int slide_known = 1)
{
    int c2p[2];
    int p2c[2];

    if (pipe(c2p) != 0 || pipe(p2c) != 0) {
        std::fprintf(stderr, "FAIL: pipe()\n");
        return {-2, -2};
    }
    struct guard_driver_child_config cc;
    struct guard_driver_parent_config pc;
    struct kernel_write_primitive prim;

    std::memset(&cc, 0, sizeof cc);
    cc.module_name = "hooks_defend";
    cc.options = HD_OPT_NONE;
    cc.auto_mode = auto_mode;
    std::memset(&pc, 0, sizeof pc);
    pc.kptr_restrict = kptr_restrict;
    pc.slide = slide;
    pc.slide_known = slide_known;
    prim.ctx = nullptr;
    prim.write_zero = fake_write_zero;

    int child_rc = -99;
    int parent_rc = -99;
    std::thread child([&]() {
        child_rc = guard_driver_child_run(c2p[1], p2c[0], &cc);
        close(c2p[1]);
        close(p2c[0]);
    });
    std::thread parent([&]() {
        parent_rc = guard_driver_parent_run(c2p[0], p2c[1], &pc, &prim);
        close(c2p[0]);
        close(p2c[1]);
    });
    child.join();
    parent.join();
    return {child_rc, parent_rc};
}

void reset()
{
    std::lock_guard<std::mutex> lk(g_mu);

    g_targets.clear();
    g_mem.clear();
    g_fail_write.clear();
    g_writes.clear();
    g_auto_enable = 1;
    g_discover_calls = 0;
    g_requires_kptr = 0;
    g_kptr_cleared = 0;
    g_kptr_addr = 0;
}

void add_target(size_t i)
{
    std::lock_guard<std::mutex> lk(g_mu);
    FakeTarget t = {0xffff000000001000ULL + i * 0x1000ULL, "kp_pre:test"};

    g_targets.push_back(t);
    g_mem[t.addr] = 0xdeadbeef00000000ULL;
}

bool expect(bool cond, const char *what)
{
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        return false;
    }
    return true;
}

bool test_plan_retry()
{
    reset();
    for (size_t i = 0; i < 3; i++)
        add_target(i);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_fail_write[g_targets[1].addr] = 1;
    }
    PairResult r = run_pair(0, 0, 0);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc == 0, "plan_retry child_rc");
    ok &= expect(r.parent_rc == 0, "plan_retry parent_rc");
    ok &= expect(g_discover_calls == 1, "plan_retry discover count");
    ok &= expect(g_writes.size() == 4, "plan_retry write count");
    ok &= expect(g_mem[g_targets[0].addr] == 0 && g_mem[g_targets[1].addr] == 0 &&
                     g_mem[g_targets[2].addr] == 0,
                 "plan_retry all zero");
    return ok;
}

bool test_auto_skip()
{
    reset();
    add_target(0);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_auto_enable = 0;
    }
    PairResult r = run_pair(1, 0, 0);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc == 0, "auto_skip child_rc");
    ok &= expect(r.parent_rc == 0, "auto_skip parent_rc");
    ok &= expect(g_discover_calls == 0, "auto_skip no discovery");
    ok &= expect(g_writes.empty(), "auto_skip no writes");
    return ok;
}

bool test_auto_armed()
{
    reset();
    add_target(0);
    PairResult r = run_pair(1, 0, 0);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc == 0, "auto_armed child_rc");
    ok &= expect(r.parent_rc == 0, "auto_armed parent_rc");
    ok &= expect(g_discover_calls == 1, "auto_armed discovery");
    ok &= expect(g_writes.size() == 1, "auto_armed write");
    return ok;
}

bool test_kptr_need()
{
    reset();
    add_target(0);
    add_target(1);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_requires_kptr = 1;
        g_kptr_addr = 0x12346000ULL;
    }
    PairResult r = run_pair(0, 0x12345000ULL, 0x1000ULL);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc == 0, "kptr child_rc");
    ok &= expect(r.parent_rc == 0, "kptr parent_rc");
    ok &= expect(g_kptr_cleared == 1, "kptr cleared");
    ok &= expect(g_discover_calls == 1, "kptr discovery");
    ok &= expect(g_writes.size() == 3, "kptr+2 target writes");
    ok &= expect(!g_writes.empty() && g_writes[0] == g_kptr_addr,
                 "kptr write first");
    return ok;
}

struct ResolveLog {
    int lines = 0;
    char last[256] = {};
};

void resolve_log(void *opaque, const char *line)
{
    auto *log = static_cast<ResolveLog *>(opaque);
    log->lines++;
    std::snprintf(log->last, sizeof log->last, "%s", line ? line : "");
}

bool test_stage_parent_resolve()
{
    reset();
    bool ok = true;
    ResolveLog log;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_auto_enable = 0;
    }
    ok &= expect(guard_stage_parent_resolve(GUARD_STAGE_MODE_OFF, "hooks_defend",
                                            "test", resolve_log, &log) == 0,
                 "resolve off skips");
    ok &= expect(guard_stage_parent_resolve(GUARD_STAGE_MODE_ON, "hooks_defend",
                                            "test", resolve_log, &log) == 1,
                 "resolve on runs");
    ok &= expect(guard_stage_parent_resolve(GUARD_STAGE_MODE_AUTO, "hooks_defend",
                                            "test", resolve_log, &log) == 0,
                 "resolve auto unarmed skips");
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_auto_enable = 1;
    }
    ok &= expect(guard_stage_parent_resolve(GUARD_STAGE_MODE_AUTO, "hooks_defend",
                                            "test", resolve_log, &log) == 1,
                 "resolve auto armed runs");
    ok &= expect(guard_stage_parent_resolve(99, "hooks_defend", "test",
                                            resolve_log, &log) < 0,
                 "resolve invalid mode fails");
    ok &= expect(log.lines >= 5, "resolve logs every decision");
    return ok;
}

bool test_kptr_zero_slide()
{
    /* A derived slide of 0 is a valid boot (KASLR offset 0 on an aligned
     * load, issue #86): the parent must still write kptr_restrict + 0. */
    reset();
    add_target(0);
    add_target(1);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_requires_kptr = 1;
        g_kptr_addr = 0x12346000ULL;
    }
    PairResult r = run_pair(0, 0x12346000ULL, 0ULL, 1);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc == 0, "zero_slide child_rc");
    ok &= expect(r.parent_rc == 0, "zero_slide parent_rc");
    ok &= expect(g_kptr_cleared == 1, "zero_slide kptr cleared");
    ok &= expect(g_discover_calls == 1, "zero_slide discovery");
    ok &= expect(g_writes.size() == 3, "zero_slide kptr+2 target writes");
    ok &= expect(!g_writes.empty() && g_writes[0] == g_kptr_addr,
                 "zero_slide kptr write first");
    return ok;
}

bool test_kptr_unknown_slide()
{
    /* An underived slide (known=0) must still fail closed. */
    reset();
    add_target(0);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_requires_kptr = 1;
    }
    PairResult r = run_pair(0, 0x12346000ULL, 0ULL, 0);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc != 0, "unknown_slide child fails");
    ok &= expect(r.parent_rc != 0, "unknown_slide parent fails");
    ok &= expect(g_kptr_cleared == 0, "unknown_slide no kptr write");
    ok &= expect(g_discover_calls == 0, "unknown_slide no discovery");
    ok &= expect(g_writes.empty(), "unknown_slide no writes");
    return ok;
}

bool test_kptr_missing()
{
    reset();
    add_target(0);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_requires_kptr = 1;
    }
    PairResult r = run_pair(0, 0, 0x1000ULL);
    std::lock_guard<std::mutex> lk(g_mu);
    bool ok = true;

    ok &= expect(r.child_rc != 0, "missing kptr child fails");
    ok &= expect(r.parent_rc != 0, "missing kptr parent fails");
    ok &= expect(g_discover_calls == 0, "missing kptr no discovery");
    ok &= expect(g_writes.empty(), "missing kptr no writes");
    return ok;
}
} // namespace

int main()
{
    bool ok = true;

    ok &= test_plan_retry();
    ok &= test_auto_skip();
    ok &= test_auto_armed();
    ok &= test_kptr_need();
    ok &= test_kptr_zero_slide();
    ok &= test_kptr_unknown_slide();
    ok &= test_kptr_missing();
    ok &= test_stage_parent_resolve();
    if (!ok)
        return 1;
    std::puts("guard_driver_test: ok");
    return 0;
}
