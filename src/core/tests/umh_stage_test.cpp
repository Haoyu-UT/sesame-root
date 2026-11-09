/* Host test for the UMH root stage's page forge and workqueue injection.
 *
 * The carrier is two forged miscdevice nodes overlaid with struct simple_attr
 * (misc_open() puts the miscdevice in file->private_data, and the fops'
 * simple_attr_read/write interpret it as simple_attr). The injection mirrors
 * the 5.10 queue path on system_unbound_wq. Everything here runs against a
 * mock kernel memory, so the encoding and the list/counter bookkeeping are
 * locked down before the device sees them. */

#include "session/umh_stage.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <span>
#include <string_view>
#include <vector>

using namespace ghostlock::session::umh;

namespace {
    class MockIo final : public Io {
    public:
        bool fail = false;
        std::map<std::uintptr_t, std::uint64_t> words;

        bool read64(std::uintptr_t address, std::uint64_t &value) override {
            if (fail) {
                return false;
            }
            const auto it = words.find(address);
            value = it == words.end() ? 0 : it->second;
            return true;
        }

        bool write64(std::uintptr_t address, std::uint64_t value) override {
            if (fail) {
                return false;
            }
            words[address] = value;
            return true;
        }
    };

    [[nodiscard]] std::uint64_t page64(const std::vector<std::byte> &page, std::size_t offset) {
        std::uint64_t value = 0;
        std::memcpy(&value, page.data() + offset, sizeof(value));
        return value;
    }

    [[nodiscard]] std::uint32_t page32(const std::vector<std::byte> &page, std::size_t offset) {
        std::uint32_t value = 0;
        std::memcpy(&value, page.data() + offset, sizeof(value));
        return value;
    }

    constexpr std::uintptr_t kWq = 0x10000;
    constexpr std::uintptr_t kPwq = 0x20000;
    constexpr std::uintptr_t kPool = 0x30000;
    constexpr std::uintptr_t kWqSymbol = 0x40000;
    constexpr std::uintptr_t kPageBase = 0x1000000;

    /* Layout chosen to clear the route's own furniture (fake lock at 0xe80,
     * fake task at 0x1280) and the TCP route's fake task at 0x5800. */
    constexpr PagePlan kPlan{
            .controller = 0x3000,
            .data = 0x3100,
            .fops = 0x3200,
            .fmt = 0x3400,
            .sub = 0x3500,
            .argv = 0x3800,
            .envp = 0x3840,
            .strings = 0x3900,
            .strings_capacity = 0x1f00,
            .completion = 0x3420,
    };

    Symbols symbols() {
        Symbols s;
        s.misc_list = 0x80000;
        s.uinput_misc = 0x81000;
        s.simple_attr_read = 0x82010;
        s.simple_attr_write = 0x82018;
        s.debugfs_u64_get = 0x82020;
        s.debugfs_u64_set = 0x82028;
        s.default_llseek = 0x82030;
        s.system_unbound_wq = kWqSymbol;
        s.call_usermodehelper_exec_work = 0x70000;
        return s;
    }

    Command command() {
        static constexpr std::string_view kArgv[] = {"sh", "-c", "id"};
        static constexpr std::string_view kEnvp[] = {"PATH=/system/bin"};
        return Command{
                .path = "/system/bin/sh",
                .argv = kArgv,
                .envp = kEnvp,
        };
    }

    void seed_kernel(MockIo &io) {
        io.words[kWqSymbol] = kWq;
        io.words[kWq + kLayout5_10.wq_dfl_pwq] = kPwq;
        io.words[kPwq + kLayout5_10.pwq_pool] = kPool;
        io.words[kPwq + kLayout5_10.pwq_wq] = kWq;
        assert(io.write32(kPwq + kLayout5_10.pwq_work_color, 2));
        assert(io.write32(kPwq + kLayout5_10.pwq_refcnt, 1));
        assert(io.write32(kPwq + kLayout5_10.pwq_nr_active, 0));
        assert(io.write32(kPwq + kLayout5_10.pwq_max_active, 8));
        const std::uintptr_t head = kPool + kLayout5_10.pool_worklist;
        io.words[head] = head;
        io.words[head + 8U] = head;
        assert(io.write32(kPool + kLayout5_10.pool_nr_idle, 1));
        assert(io.write32(kPool + kLayout5_10.pool_nr_running, 0));
    }

    void map_page(MockIo &io, const std::vector<std::byte> &page) {
        for (std::size_t offset = 0; offset + 8U <= page.size(); offset += 8U) {
            io.words[kPageBase + offset] = page64(page, offset);
        }
    }

    void test_forge() {
        std::vector<std::byte> page(0x8000, std::byte{0});
        const Symbols s = symbols();
        Forged forged;
        assert(forge_page(page, kPageBase, kLayout5_10, s, kPlan, command(), forged));

        assert(forged.controller == kPageBase + kPlan.controller);
        assert(forged.data == kPageBase + kPlan.data);
        assert(forged.controller_list == forged.controller + kLayout5_10.misc_list);
        assert(forged.data_list == forged.data + kLayout5_10.misc_list);

        /* Controller: minor 223 while probing; name is the simple_attr set
         * callback; fops points at the forged table; list.next is D. */
        assert(page32(page, kPlan.controller + kLayout5_10.misc_minor) == 223);
        assert(page64(page, kPlan.controller + kLayout5_10.misc_name) == s.debugfs_u64_set);
        assert(page64(page, kPlan.controller + kLayout5_10.misc_fops) == forged.fops);
        assert(page64(page, kPlan.controller + kLayout5_10.misc_list) == forged.data_list);
        assert(page64(page, kPlan.controller + kLayout5_10.sa_data) ==
               forged.controller + kLayout5_10.misc_minor);
        assert(page64(page, kPlan.controller + kLayout5_10.sa_fmt) == forged.fmt);

        /* Data: list.next is the real uinput node, so misc_list stays walkable
         * after the two fake nodes; data points at C.data. */
        assert(page32(page, kPlan.data + kLayout5_10.misc_minor) == 223);
        assert(page64(page, kPlan.data + kLayout5_10.misc_list) ==
               s.uinput_misc + kLayout5_10.misc_list);
        assert(page64(page, kPlan.data + kLayout5_10.sa_data) ==
               forged.controller + kLayout5_10.sa_data);

        assert(page64(page, kPlan.fops + kLayout5_10.fops_owner) == 0);
        assert(page64(page, kPlan.fops + kLayout5_10.fops_llseek) == s.default_llseek);
        assert(page64(page, kPlan.fops + kLayout5_10.fops_read) == s.simple_attr_read);
        assert(page64(page, kPlan.fops + kLayout5_10.fops_write) == s.simple_attr_write);

        assert(std::memcmp(page.data() + kPlan.fmt, "%llu\n", 6) == 0);

        /* completion: done = 0 and wait.task_list self-linked. */
        assert(page32(page, kPlan.completion + kLayout5_10.comp_done) == 0);
        const std::uintptr_t task_list = forged.completion + kLayout5_10.comp_task_list;
        assert(page64(page, kPlan.completion + kLayout5_10.comp_task_list) == task_list);
        assert(page64(page, kPlan.completion + kLayout5_10.comp_task_list + 8U) == task_list);

        /* subprocess_info skeleton. */
        assert(page64(page, kPlan.sub + kLayout5_10.sub_complete) == forged.completion);
        assert(page64(page, kPlan.sub + kLayout5_10.sub_path) == forged.path);
        assert(page64(page, kPlan.sub + kLayout5_10.sub_argv) == forged.argv);
        assert(page64(page, kPlan.sub + kLayout5_10.sub_envp) == forged.envp);
        assert(page32(page, kPlan.sub + kLayout5_10.sub_wait) == 0);

        /* Strings and pointer arrays. */
        const auto string_at = [&](std::uintptr_t address) {
            assert(address >= kPageBase && address - kPageBase < page.size());
            return std::string_view(
                    reinterpret_cast<const char *>(page.data() +
                                                   static_cast<std::size_t>(address - kPageBase)));
        };
        assert(string_at(forged.path) == "/system/bin/sh");
        assert(string_at(page64(page, kPlan.argv)) == "sh");
        assert(string_at(page64(page, kPlan.argv + 8U)) == "-c");
        assert(string_at(page64(page, kPlan.argv + 16U)) == "id");
        assert(page64(page, kPlan.argv + 24U) == 0);
        assert(string_at(page64(page, kPlan.envp)) == "PATH=/system/bin");
        assert(page64(page, kPlan.envp + 8U) == 0);

        /* A plan that overlaps the fops table with the subprocess_info is
         * rejected instead of silently corrupting the page. */
        PagePlan bad = kPlan;
        bad.sub = kPlan.fops + 0x10;
        Forged ignored;
        assert(!forge_page(page, kPageBase, kLayout5_10, s, bad, command(), ignored));
    }

    void test_inject() {
        MockIo io;
        seed_kernel(io);
        std::vector<std::byte> page(0x8000, std::byte{0});
        Forged forged;
        assert(forge_page(page, kPageBase, kLayout5_10, symbols(), kPlan, command(), forged));
        map_page(io, page);

        bool woke = false;
        const InjectResult result = inject(
                io, kLayout5_10, symbols(), forged, [&woke]() { woke = true; return true; });
        assert(result.status == InjectStatus::Ok);
        assert(result.woke && woke);
        assert(result.work == forged.sub);

        const std::uintptr_t head = kPool + kLayout5_10.pool_worklist;
        const std::uintptr_t entry = forged.sub + kLayout5_10.work_entry;
        const std::uint64_t expected_data =
                kPwq | 1U | 4U | (2U << 4U); /* PENDING | PWQ | color 2 */
        assert(io.words[forged.sub + kLayout5_10.work_data] == expected_data);
        assert(io.words[forged.sub + kLayout5_10.work_entry] == head);
        assert(io.words[forged.sub + kLayout5_10.work_entry + 8U] == head);
        assert(io.words[forged.sub + kLayout5_10.work_func] ==
               symbols().call_usermodehelper_exec_work);
        assert(io.words[forged.sub + kLayout5_10.sub_complete] == forged.completion);

        /* pwq counters: nr_in_flight[2]++, nr_active++, refcnt++ (get_pwq). */
        std::uint32_t value = 0;
        assert(io.read32(kPwq + kLayout5_10.pwq_nr_in_flight + 2U * 4U, value) && value == 1);
        assert(io.read32(kPwq + kLayout5_10.pwq_nr_active, value) && value == 1);
        assert(io.read32(kPwq + kLayout5_10.pwq_refcnt, value) && value == 2);

        /* The worklist is now head <-> entry <-> head. */
        assert(io.words[head] == entry);
        assert(io.words[head + 8U] == entry);
    }

    void test_inject_rejections() {
        /* pwq->wq must be the wq we walked from. */
        {
            MockIo io;
            seed_kernel(io);
            std::vector<std::byte> page(0x8000, std::byte{0});
            Forged forged;
            assert(forge_page(page, kPageBase, kLayout5_10, symbols(), kPlan, command(), forged));
            map_page(io, page);
            io.words[kPwq + kLayout5_10.pwq_wq] = 0x9999;
            const InjectResult result =
                    inject(io, kLayout5_10, symbols(), forged, [] { return false; });
            assert(result.status == InjectStatus::BadTopology);
        }
        /* A non-empty pool worklist is busy: the caller retries, never probes. */
        {
            MockIo io;
            seed_kernel(io);
            std::vector<std::byte> page(0x8000, std::byte{0});
            Forged forged;
            assert(forge_page(page, kPageBase, kLayout5_10, symbols(), kPlan, command(), forged));
            map_page(io, page);
            const std::uintptr_t head = kPool + kLayout5_10.pool_worklist;
            io.words[head] = 0x1234;
            const InjectResult result =
                    inject(io, kLayout5_10, symbols(), forged, [] { return false; });
            assert(result.status == InjectStatus::PoolBusy);
        }
        /* An IO failure aborts before any counter is touched. */
        {
            MockIo io;
            seed_kernel(io);
            io.fail = true;
            const InjectResult result =
                    inject(io, kLayout5_10, symbols(), Forged{}, [] { return false; });
            assert(result.status == InjectStatus::IoError);
        }
    }
} // namespace

int main() {
    test_forge();
    test_inject();
    test_inject_rejections();
    std::printf("umh_stage_test: ok\n");
    return 0;
}
