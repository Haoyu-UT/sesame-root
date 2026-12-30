/* Unit tests for umh_core_queue / umh_core_restore fail-closed capture and
 * verified verbatim restore (issue #95 Step 1). */

#include "support/umh_core.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <map>
#include <vector>

namespace {
    constexpr uint64_t kTextBase = 0xffff800000000000ULL;
    constexpr uint64_t kHostSymbol = 0x10000;
    constexpr uint64_t kHostAddr = kTextBase + kHostSymbol;

    struct MockIo {
        std::map<uint64_t, uint64_t> mem;
        uint64_t fail_read_addr = 0;
        uint64_t fail_write_addr = 0;
        uint64_t drop_write_addr = 0; /* write returns 0 but stores nothing */
        std::vector<uint64_t> writes;
        uint64_t watch_complete_addr = 0;
        int complete_reads_before_zero = -1; /* <0 = kernel never xchg()s complete */
        int read_count_for_complete = 0;
        bool kernel_xchg_done = false;

        static int read_cb(void *ctx, uint64_t addr, uint64_t *out) {
            auto *m = static_cast<MockIo *>(ctx);
            if (addr == m->fail_read_addr) return -1;
            if (addr == m->watch_complete_addr && !m->kernel_xchg_done &&
                m->complete_reads_before_zero >= 0) {
                if (m->read_count_for_complete++ >= m->complete_reads_before_zero) {
                    m->mem[addr] = 0; /* single kernel xchg store */
                    m->kernel_xchg_done = true;
                }
            }
            *out = m->mem[addr];
            return 0;
        }
        static int write_cb(void *ctx, uint64_t addr, uint64_t val) {
            auto *m = static_cast<MockIo *>(ctx);
            m->writes.push_back(addr);
            if (addr == m->fail_write_addr) return -1;
            if (addr != m->drop_write_addr) m->mem[addr] = val;
            return 0;
        }
        int host_writes() const {
            int n = 0;
            for (uint64_t a : writes)
                if (a >= kHostAddr && a < kHostAddr + 0x100) ++n;
            return n;
        }
        bool host_restored_verbatim(const uint64_t orig[UMH_FIELD_COUNT],
                                    uint64_t offs[UMH_FIELD_COUNT]) const {
            for (int i = 0; i < UMH_FIELD_COUNT; ++i)
                if (mem.at(kHostAddr + offs[i]) != orig[i]) return false;
            return true;
        }
    };

    uint64_t g_offs[UMH_FIELD_COUNT];

    umh_core_facts make_facts(MockIo &m, uint64_t orig[UMH_FIELD_COUNT]) {
        const uint32_t offs[UMH_FIELD_COUNT] = {
            0x18 /* FUNC */, 0x20 /* COMPLETE */, 0x28 /* PATH */,
            0x30 /* ARGV */, 0x38 /* ENVP */, 0x40 /* WAIT */,
            0x48 /* INIT */, 0x50 /* CLEANUP */,
        };
        umh_core_facts f{};
        f.exec_work = 0x12345;
        f.work_func = offs[UMH_FIELD_FUNC];
        f.sub_complete = offs[UMH_FIELD_COMPLETE];
        f.sub_path = offs[UMH_FIELD_PATH];
        f.sub_argv = offs[UMH_FIELD_ARGV];
        f.sub_envp = offs[UMH_FIELD_ENVP];
        f.sub_wait = offs[UMH_FIELD_WAIT];
        f.sub_init = offs[UMH_FIELD_INIT];
        f.sub_cleanup = offs[UMH_FIELD_CLEANUP];
        f.comp_task_list = 0x10;
        f.host.symbol = kHostSymbol;
        f.host.restorable = 1;
        for (int i = 0; i < UMH_FIELD_COUNT; ++i) {
            f.host.has[i] = 1;
            f.host.original[i] = orig[i]; /* profile-shaped placeholder */
            m.mem[kHostAddr + offs[i]] = orig[i];
            g_offs[i] = offs[i];
        }
        return f;
    }
} // namespace

int main() {
    /* Non-zero small integers and non-image (heap-like) pointers included on
     * purpose: restore must write exact live bits, never text_base+offset. */
    uint64_t orig[UMH_FIELD_COUNT] = {
        0xffff800000012340ULL, /* image-like func */
        0xffffff8f00112233ULL, /* heap-like complete pointer */
        0x000000000000002aULL, /* small integer at path slot */
        0xffffff8f00445566ULL, /* heap-like argv pointer */
        0ULL,                  /* NULL envp */
        0x0000000000000100ULL, /* small integer at wait slot */
        0xffff80000009abcdULL, /* image-like init */
        0x0000000000000007ULL, /* small integer at cleanup slot */
    };
    const uint64_t fake_path = 0xffff800000aa0000ULL;
    const uint64_t fake_argv = 0xffff800000aa0100ULL;
    const uint64_t fake_comp = 0xffff800000aa0200ULL;
    const uint64_t fake_envp = 0xffff800000aa0300ULL;

    /* 1. restorable == 0 refuses with -2 before ANY write. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        f.host.restorable = 0;
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_host_restorable(&f) == 0);
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == -2);
        assert(m.writes.empty() && f.host.queued == 0);
        assert(umh_core_restore(&io, &f, kTextBase) == 0);
        assert(m.writes.empty());
    }

    /* 2. Missing has[] refuses before any write. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        f.host.has[UMH_FIELD_CLEANUP] = 0;
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == -2);
        assert(m.writes.empty());
    }

    /* 3. Live original read failure refuses before any write. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        m.fail_read_addr = kHostAddr + f.sub_path;
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == -2);
        assert(m.writes.empty());
    }

    /* 4. Happy path: exact verbatim restore, work.func restored FIRST after barrier. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == 0);
        assert(m.mem[kHostAddr + f.work_func] == kTextBase + f.exec_work);
        m.watch_complete_addr = kHostAddr + f.sub_complete;
        m.complete_reads_before_zero = 2;
        m.writes.clear();
        assert(umh_core_restore(&io, &f, kTextBase) == 0);
        assert(m.host_restored_verbatim(orig, g_offs));
        assert(f.host.queued == 0);
        uint64_t first_host_write = 0;
        for (uint64_t a : m.writes) {
            if (a >= kHostAddr && a < kHostAddr + 0x100) { first_host_write = a; break; }
        }
        assert(first_host_write == kHostAddr + f.work_func);
        assert(m.mem[fake_argv + 24] == 0);
    }

    /* 5. Mid-patch write failure after host touched: restore still recovers all. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        m.drop_write_addr = kHostAddr + f.sub_argv;
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == -1);
        assert(f.host.queued == 1);
        m.drop_write_addr = 0;
        m.watch_complete_addr = kHostAddr + f.sub_complete;
        m.complete_reads_before_zero = 1;
        assert(umh_core_restore(&io, &f, kTextBase) == 0);
        assert(m.host_restored_verbatim(orig, g_offs));
    }

    /* 6. Restore failure on one field still attempts all others, returns -1. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == 0);
        m.watch_complete_addr = kHostAddr + f.sub_complete;
        m.complete_reads_before_zero = 0;
        m.writes.clear();
        m.drop_write_addr = kHostAddr + f.sub_complete; /* readback will mismatch */
        assert(umh_core_restore(&io, &f, kTextBase) == -1);
        assert(f.host.queued == 1);
        for (int i = 0; i < UMH_FIELD_COUNT; ++i) {
            if (i == UMH_FIELD_COMPLETE) continue;
            assert(m.mem[kHostAddr + g_offs[i]] == orig[i]);
        }
        /* func must have been written during this restore despite failure */
        bool func_written = false;
        for (uint64_t a : m.writes)
            if (a == kHostAddr + f.work_func) func_written = true;
        assert(func_written);
    }


    /* 7. complete never released (never ran): restore still restores all words verbatim. */
    {
        MockIo m;
        auto f = make_facts(m, orig);
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_queue(&io, &f, kTextBase, fake_path, fake_path, 1, 2,
                              fake_argv, fake_comp, fake_envp) == 0);
        m.watch_complete_addr = kHostAddr + f.sub_complete;
        m.complete_reads_before_zero = -1; /* never becomes 0 */
        assert(umh_core_restore(&io, &f, kTextBase) == 0);
        assert(m.host_restored_verbatim(orig, g_offs));
    }

    /* 8. umh_core_write_cstr writes NUL-padded qwords and stops at NUL. */
    {
        MockIo m;
        umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
        assert(umh_core_write_cstr(&io, 0x500000, "abc") == 0);
        assert(m.mem[0x500000] == 0x00636261ULL);
        assert(umh_core_write_cstr(&io, 0x500100, "123456789") == 0);
        assert(m.mem[0x500100] == 0x3837363534333231ULL); /* "12345678" */
        assert(m.mem[0x500108] == 0x39ULL);                 /* "9\0" */
    }

    /* 9. umh_core_execute status codes, injected trigger, barrier semantics. */
    {
        struct TrigCtx {
            MockIo *m;
            uint64_t watch;
            int reads_before_zero;
            uint64_t drop_on_trigger;
            int ret;
            int calls;
        };
        auto trig_cb = [](void *p) -> int {
            auto *t = static_cast<TrigCtx *>(p);
            ++t->calls;
            t->m->watch_complete_addr = t->watch;
            t->m->complete_reads_before_zero = t->reads_before_zero;
            t->m->read_count_for_complete = 0;
            t->m->kernel_xchg_done = false;
            if (t->drop_on_trigger) t->m->drop_write_addr = t->drop_on_trigger;
            return t->ret;
        };
        auto params_for = [&](TrigCtx *t) {
            umh_core_params p{};
            p.text_base = kTextBase;
            p.path = fake_path;
            p.arg0 = fake_path;
            p.arg1 = fake_path + 8;
            p.arg2 = fake_path + 16;
            p.argv_alias = fake_argv;
            p.comp_alias = fake_comp;
            p.envp_alias = fake_envp;
            p.trigger = trig_cb;
            p.trigger_ctx = t;
            return p;
        };

        /* REFUSED: no trigger, zero writes. */
        {
            MockIo m;
            auto f = make_facts(m, orig);
            f.host.restorable = 0;
            umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
            TrigCtx tc{&m, kHostAddr + f.sub_complete, 0, 0, 1, 0};
            auto p = params_for(&tc);
            assert(umh_core_execute(&io, &f, &p) == UMH_CORE_REFUSED);
            assert(tc.calls == 0 && m.host_writes() == 0);
        }
        /* PATCH_FAILED before host touched: no trigger, restore not needed. */
        {
            MockIo m;
            auto f = make_facts(m, orig);
            m.fail_write_addr = fake_argv; /* scratch argv write fails */
            umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
            TrigCtx tc{&m, kHostAddr + f.sub_complete, 0, 0, 1, 0};
            auto p = params_for(&tc);
            assert(umh_core_execute(&io, &f, &p) == UMH_CORE_PATCH_FAILED);
            assert(tc.calls == 0 && m.host_writes() == 0);
        }
        /* OK: kernel xchg completes during barrier, host restored verbatim. */
        {
            MockIo m;
            auto f = make_facts(m, orig);
            umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
            TrigCtx tc{&m, kHostAddr + f.sub_complete, 2, 0, 1, 0};
            auto p = params_for(&tc);
            assert(umh_core_execute(&io, &f, &p) == UMH_CORE_OK);
            assert(tc.calls == 1 && m.host_restored_verbatim(orig, g_offs));
            assert(f.host.queued == 0 && m.mem[fake_argv + 24] == 0);
        }
        /* TRIGGER_FAILED: host restored verbatim. */
        {
            MockIo m;
            auto f = make_facts(m, orig);
            umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
            TrigCtx tc{&m, kHostAddr + f.sub_complete, -1, 0, 0, 0};
            auto p = params_for(&tc);
            assert(umh_core_execute(&io, &f, &p) == UMH_CORE_TRIGGER_FAILED);
            assert(m.host_restored_verbatim(orig, g_offs));
        }
        /* RESTORE_DIRTY: restore readback mismatch surfaces dirty status. */
        {
            MockIo m;
            auto f = make_facts(m, orig);
            umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
            TrigCtx tc{&m, kHostAddr + f.sub_complete, 0,
                       kHostAddr + f.sub_complete, 1, 0};
            auto p = params_for(&tc);
            assert(umh_core_execute(&io, &f, &p) == UMH_CORE_RESTORE_DIRTY);
            assert(f.host.queued == 1);
        }
        /* BARRIER_TIMEOUT: ~4 s barrier loop times out, fields still restored. */
        {
            MockIo m;
            auto f = make_facts(m, orig);
            umh_core_io io{&m, &MockIo::read_cb, &MockIo::write_cb};
            TrigCtx tc{&m, kHostAddr + f.sub_complete, -1, 0, 1, 0};
            auto p = params_for(&tc);
            assert(umh_core_execute(&io, &f, &p) == UMH_CORE_BARRIER_TIMEOUT);
            assert(m.host_restored_verbatim(orig, g_offs));
        }
    }
    std::puts("umh_core_test: all cases passed");
    return 0;
}
