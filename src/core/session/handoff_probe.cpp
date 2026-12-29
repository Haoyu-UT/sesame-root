#include "session/handoff_probe.hpp"

#include "support/native_resource.hpp"

#include <array>
#include <cerrno>
#include <fcntl.h>
#include <cstdio>
#include <string>
#include <string_view>
#include <unistd.h>
#include <poll.h>
#include <chrono>
#include <sys/random.h>

namespace ghostlock::session {
    namespace {
        /* Drain whatever the nonblocking pipe currently holds. Bounded per
         * call so a noisy writer cannot starve the polling loop. */
        void drain_pipe(int fd, std::string &pending) noexcept {
            if (fd < 0) return;
            char chunk[4096];
            for (int n = 0; n < 32; ++n) {
                const ssize_t r = read(fd, chunk, sizeof(chunk));
                if (r > 0) {
                    pending.append(chunk, static_cast<size_t>(r));
                    continue;
                }
                if (r < 0 && errno == EINTR) continue;
                break;
            }
            if (pending.size() > 1048576) {
                pending.erase(0, pending.size() - 262144);
            }
        }

        /* Feed complete lines into result. Nothing before this run's exact
         * HANDOFF-TOKEN line is accepted. */
        void parse_lines(std::string &pending, const std::string &token_line,
                         HandoffProbeResult &result) noexcept {
            size_t start = 0;
            while (start < pending.size()) {
                const size_t nl = pending.find('\n', start);
                if (nl == std::string::npos) break;
                std::string_view line(pending.data() + start, nl - start);
                if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
                if (line == token_line) {
                    result.token_seen = true;
                } else if (result.token_seen) {
                    if (line.contains("[+] KernelSU module loaded") ||
                        line.contains("[+] KernelSU already loaded")) {
                        result.ksu_log_loaded = true;
                    }
                    if (line.contains("[!] KernelSU module not loaded")) {
                        result.ksu_log_failed = true;
                    }
                    if (line.contains("HANDOFF-SUMMARY handoff=ok")) {
                        result.handoff_ok = true;
                    }
                    if (line.contains("HANDOFF-SUMMARY handoff=manager-not-ready")) {
                        result.handoff_failed = true;
                    }
                    if (line.starts_with("ENFORCE-RESTORE ") &&
                        (line.contains("wrote=1") || line.contains("readback=1"))) {
                        result.enforce_restored = true;
                    }
                }
                start = nl + 1;
            }
            if (start > 0) pending.erase(0, start);
        }

        bool step_pipe(int fd, int timeout_ms, std::string &pending,
                       const std::string &token_line, HandoffProbeResult &result) noexcept {
            if (fd >= 0) {
                struct pollfd pfd{};
                pfd.fd = fd;
                pfd.events = POLLIN;
                int rc;
                do { rc = poll(&pfd, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
            } else if (timeout_ms > 0) {
                usleep(static_cast<useconds_t>(timeout_ms) * 1000U);
            }
            drain_pipe(fd, pending);
            parse_lines(pending, token_line, result);
            return true;
        }

        /* Positive enforcing evidence only: a literal '1' read from the node.
         * An unreadable node is NOT treated as proof here (see #96); the
         * script's token-bound ENFORCE-RESTORE wrote=1 report covers the case
         * where SELinux policy denies the app a read of selinuxfs. */
        bool read_enforce_literal_one() noexcept {
            support::UniqueFd fd(open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC));
            if (!fd.valid()) return false;
            std::array<char, 4> buffer{};
            const ssize_t n = read(fd.get(), buffer.data(), buffer.size());
            return n > 0 && buffer[0] == '1';
        }

        std::string make_token() noexcept {
            unsigned char bytes[8]{};
            const ssize_t got = getrandom(bytes, sizeof(bytes), 0);
            if (got != static_cast<ssize_t>(sizeof(bytes))) {
                const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
                const uint64_t mixed = static_cast<uint64_t>(now) ^
                                       (static_cast<uint64_t>(getpid()) << 32);
                for (size_t i = 0; i < 8; ++i)
                    bytes[i] = static_cast<unsigned char>((mixed >> (i * 8)) & 0xff);
            }
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(16);
            for (unsigned char b : bytes) {
                out.push_back(kHex[(b >> 4) & 0xf]);
                out.push_back(kHex[b & 0xf]);
            }
            return out;
        }
    } // namespace

    KsuModuleState parse_kernelsu_modules_line(std::string_view line) noexcept {
        size_t pos = 0;
        size_t field = 0;
        while (pos < line.size()) {
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
            const size_t start = pos;
            while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
            if (start == pos) break;
            if (field == 0 && line.substr(start, pos - start) != "kernelsu") {
                return KsuModuleState::Absent;
            }
            if (field == 4) {
                const std::string_view state = line.substr(start, pos - start);
                if (state == "Live") return KsuModuleState::Live;
                if (state == "Loading") return KsuModuleState::Loading;
                return KsuModuleState::Other;
            }
            ++field;
        }
        return KsuModuleState::Absent;
    }

    KsuModuleState parse_kernelsu_modules_text(std::string_view content) noexcept {
        size_t start = 0;
        while (start <= content.size()) {
            const size_t nl = content.find('\n', start);
            const size_t end = nl == std::string::npos ? content.size() : nl;
            const KsuModuleState st = parse_kernelsu_modules_line(content.substr(start, end - start));
            if (st != KsuModuleState::Absent) return st;
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
        return KsuModuleState::Absent;
    }

    KsuModuleState kernelsu_module_state() noexcept {
        KsuModuleState state = KsuModuleState::Absent;
        support::UniqueFd fd(open("/proc/modules", O_RDONLY | O_CLOEXEC));
        if (!fd.valid()) return state;
        std::string data;
        char chunk[4096];
        for (;;) {
            const ssize_t n = read(fd.get(), chunk, sizeof(chunk));
            if (n > 0) data.append(chunk, static_cast<size_t>(n));
            else {
                if (n < 0 && errno == EINTR) continue;
                break;
            }
        }
        size_t start = 0;
        while (start < data.size()) {
            const size_t nl = data.find('\n', start);
            const size_t end = nl == std::string::npos ? data.size() : nl;
            const KsuModuleState line_state = parse_kernelsu_modules_line(
                std::string_view(data.data() + start, end - start));
            if (line_state != KsuModuleState::Absent) state = line_state;
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
        return state;
    }

    bool kernelsu_module_visible() noexcept {
        return kernelsu_module_state() == KsuModuleState::Live;
    }

    bool handoff_probe_channel_open(int &rfd_out, int &wfd_out,
                                    std::string &pipe_path_out,
                                    std::string &token_out) noexcept {
        rfd_out = -1;
        wfd_out = -1;
        int fds[2]{};
        if (pipe(fds) != 0) return false;
        for (int fd : fds) {
            (void) fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
        const int fl = fcntl(fds[0], F_GETFL);
        if (fl >= 0) (void) fcntl(fds[0], F_SETFL, fl | O_NONBLOCK);
        rfd_out = fds[0];
        wfd_out = fds[1];
        pipe_path_out = "/proc/" + std::to_string(getpid()) + "/fd/" + std::to_string(fds[1]);
        token_out = make_token();
        return true;
    }

    HandoffProbeResult handoff_probe_run(const HandoffPollPolicy &policy,
                                         int report_read_fd,
                                         std::string_view expected_token) noexcept {
        HandoffProbeResult result;
        const std::string token_line = "HANDOFF-TOKEN=" + std::string(expected_token);
        std::string pending;

        if (report_read_fd >= 0) {
            const int fl = fcntl(report_read_fd, F_GETFL);
            if (fl >= 0) (void) fcntl(report_read_fd, F_SETFL, fl | O_NONBLOCK);
        }

        for (uint32_t i = 0; i < policy.module_poll_attempts; i++) {
            if (i > 0 || result.token_seen) {
                step_pipe(report_read_fd, policy.module_poll_interval_ms > 0
                                              ? static_cast<int>(policy.module_poll_interval_ms) : 0,
                          pending, token_line, result);
            } else {
                step_pipe(report_read_fd, 0, pending, token_line, result);
                usleep(policy.module_poll_interval_ms * 1000U);
            }
            const KsuModuleState state = kernelsu_module_state();
            result.module_loading = (state == KsuModuleState::Loading);
            if (state == KsuModuleState::Live) {
                result.module_visible = true;
                result.module_loading = false;
                break;
            }
        }
        /* Always make one nonblocking drain pass even with zero module polls. */
        step_pipe(report_read_fd, 0, pending, token_line, result);

        for (uint32_t i = 0;
             i < policy.log_poll_attempts &&
             !(result.ksu_log_loaded || result.ksu_log_failed || result.handoff_ok ||
               result.handoff_failed);
             i++) {
            step_pipe(report_read_fd,
                      static_cast<int>(policy.log_poll_interval_ms), pending,
                      token_line, result);
        }
        drain_pipe(report_read_fd, pending);
        parse_lines(pending, token_line, result);

        for (uint32_t i = 0;
             result.ready() && !result.enforce_ok &&
             i < policy.enforce_poll_attempts;
             i++) {
            step_pipe(report_read_fd,
                      static_cast<int>(policy.enforce_poll_interval_ms), pending,
                      token_line, result);
            result.enforce_ok = result.enforce_restored || read_enforce_literal_one();
        }
        drain_pipe(report_read_fd, pending);
        parse_lines(pending, token_line, result);
        if (policy.enforce_poll_attempts > 0 &&
            result.ready() && !result.enforce_ok) {
            result.enforce_ok = result.enforce_restored || read_enforce_literal_one();
        }

        return result;
    }
} // namespace ghostlock::session
