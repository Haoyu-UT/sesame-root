#include "support/run_state.hpp"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <unistd.h>

namespace ghostlock::support::run_state {
    namespace {
        constexpr char kMarker = static_cast<char>(0x1e);
        constexpr const char *kAckLine = "\x1eGLK_STATUS_ACK";
        constexpr int kAckTimeoutMs = 5000;
        constexpr size_t kMaxLine = 64;

        bool g_enabled = false;

        void emit(const char *step, const char *status) noexcept {
            const std::string line = format_event(step, status);
            std::fwrite(line.data(), 1, line.size(), stdout);
            std::fflush(stdout);
        }

        /* Reads one newline-terminated line from stdin with a bounded wait and
         * reports whether it is the app's ACK marker. */
        bool wait_ack() noexcept {
            char line[kMaxLine];
            size_t used = 0;
            while (true) {
                struct pollfd pfd = {STDIN_FILENO, POLLIN, 0};
                if (poll(&pfd, 1, kAckTimeoutMs) <= 0) return false;
                char c = '\0';
                if (read(STDIN_FILENO, &c, 1) <= 0) return false;
                if (c == '\n') break;
                if (used + 1 >= sizeof(line)) return false;
                line[used++] = c;
            }
            line[used] = '\0';
            return is_ack(line);
        }

        /* The status channel is best-effort: a missing ACK disables it for the
         * rest of the run instead of stalling the attack. */
        void disable_on_timeout() noexcept {
            std::fprintf(stderr,
                         "warning: status record ACK timeout; disabling status record "
                         "for this run (rerun without --enable-status-record)\n");
            std::fprintf(stdout, "%cGLK_STATUS_DISABLED\n", kMarker);
            std::fflush(stdout);
            g_enabled = false;
        }

        void transition(const char *step, const char *status) noexcept {
            if (!g_enabled || step == nullptr) return;
            emit(step, status);
            if (!wait_ack()) disable_on_timeout();
        }
    } // namespace

    std::string format_event(std::string_view step, std::string_view status) {
        std::string line;
        line.reserve(step.size() + status.size() + 24);
        line.push_back(kMarker);
        line.append("GLK_STATUS ");
        line.append(step.data(), step.size());
        line.push_back(' ');
        line.append(status.data(), status.size());
        line.push_back('\n');
        return line;
    }

    bool is_ack(std::string_view line) { return line == kAckLine; }

    void configure(bool enabled) noexcept { g_enabled = enabled; }

    bool enabled() noexcept { return g_enabled; }

    void enter(const char *step) noexcept { transition(step, "in_progress"); }

    void complete(const char *step) noexcept { transition(step, "completed"); }

    std::string format_carrier_request(std::string_view auto_first,
                                       std::string_view auto_second) {
        std::string line;
        line.push_back(kMarker);
        line.append("GLK_CARRIER_REQ ");
        line.append(auto_first.data(), auto_first.size());
        line.push_back(' ');
        line.append(auto_second.data(), auto_second.size());
        line.push_back('\n');
        return line;
    }

    namespace {
        bool valid_path_token(std::string_view token) {
            if (token.empty() || token.size() >= 256 || token[0] != '/') {
                return false;
            }
            for (const char c : token) {
                if (c <= ' ' || c == '\x7f') return false;
            }
            return true;
        }
    }

    CarrierReply parse_carrier_reply(std::string_view line) {
        CarrierReply reply;
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.remove_suffix(1);
        }
        const std::string marker(1, kMarker);
        if (line == marker + "GLK_CARRIER_AUTO") {
            return reply;
        }
        const std::string prefix = marker + "GLK_CARRIER_PICK ";
        if (line.size() <= prefix.size() ||
            line.substr(0, prefix.size()) != prefix) {
            return reply;
        }
        const std::string_view rest = line.substr(prefix.size());
        const std::size_t sep = rest.find(' ');
        if (sep == std::string_view::npos || rest.find(' ', sep + 1) != std::string_view::npos) {
            return reply;
        }
        const std::string_view first = rest.substr(0, sep);
        const std::string_view second = rest.substr(sep + 1);
        if (!valid_path_token(first) || !valid_path_token(second)) {
            return reply;
        }
        reply.pick = true;
        reply.first.assign(first.data(), first.size());
        reply.second.assign(second.data(), second.size());
        return reply;
    }

    CarrierReply request_carrier_nodes(const std::string &auto_first,
                                       const std::string &auto_second,
                                       int timeout_ms) noexcept {
        CarrierReply reply;
        if (!g_enabled) return reply;
        try {
            const std::string request = format_carrier_request(
                    auto_first.empty() ? "-" : auto_first,
                    auto_second.empty() ? "-" : auto_second);
            std::fwrite(request.data(), 1, request.size(), stdout);
            std::fflush(stdout);
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(timeout_ms);
            std::string line;
            char c = '\0';
            while (true) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) return reply;
                long long remaining =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                                deadline - now).count();
                if (remaining < 1) remaining = 1;
                struct pollfd pfd = {STDIN_FILENO, POLLIN, 0};
                const int ready = poll(&pfd, 1, static_cast<int>(remaining));
                if (ready < 0) {
                    if (errno == EINTR) continue;
                    return reply;
                }
                if (ready == 0) return reply;
                const ssize_t got = read(STDIN_FILENO, &c, 1);
                if (got <= 0) return reply;
                if (c == '\n') break;
                if (c == '\r') continue;
                if (line.size() >= 512) return reply;
                line.push_back(c);
            }
            return parse_carrier_reply(line);
        } catch (...) {
            return reply;
        }
    }
} // namespace ghostlock::support::run_state
