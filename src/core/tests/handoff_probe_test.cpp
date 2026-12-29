/* Host fixed-vector test for the KernelSU handoff probes. Locks the legacy
 * marker matching and the poll-policy short circuits; the enforce path is a
 * real syscall and is only checked when the host exposes the file. */

#include "session/handoff_probe.hpp"

#include <cassert>
#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <string>

using namespace ghostlock;

namespace {
    struct TempLogDir {
        char path[64];
        std::string log_path;
    };

    TempLogDir make_temp_log_dir(const char *contents) {
        TempLogDir dir{};
        snprintf(dir.path, sizeof(dir.path), "/tmp/ghostlock_handoff_XXXXXX");
        assert(mkdtemp(dir.path) != nullptr);
        dir.log_path = std::string(dir.path) + "/.ghostlock_ksu.log";
        if (contents) {
            FILE *file = fopen(dir.log_path.c_str(), "w");
            assert(file != nullptr);
            fputs(contents, file);
            fclose(file);
        }
        return dir;
    }

    void remove_temp_log_dir(const TempLogDir &dir) {
        unlink(dir.log_path.c_str());
        rmdir(dir.path);
    }
} // namespace

int32_t main(void) {
    /* /proc/modules state parsing: field 5 is the state; taint flags follow
     * the address and must never be mistaken for it. Loading is not ready. */
    using ghostlock::session::KsuModuleState;
    assert(ghostlock::session::parse_kernelsu_modules_line(
               "kernelsu 217088 1 - Live 0xffffffedc85fb000 (OE)") ==
           KsuModuleState::Live);
    assert(ghostlock::session::parse_kernelsu_modules_line(
               "kernelsu 217088 0 - Loading 0xffffffedc85fb000") ==
           KsuModuleState::Loading);
    assert(ghostlock::session::parse_kernelsu_modules_line(
               "kernelsu 217088 0 - Unloading 0xffffffedc85fb000 (O)") ==
           KsuModuleState::Other);
    assert(ghostlock::session::parse_kernelsu_modules_line(
               "kernelsu_extra 217088 0 - Live 0x1") == KsuModuleState::Absent);
    assert(ghostlock::session::parse_kernelsu_modules_line("kernelsu") ==
           KsuModuleState::Absent);
    const char *proc_modules_loading =
        "goodix_core 303104 0 - Live 0x0000000000000000 (O)\n"
        "kernelsu 217088 0 - Loading 0xffffffedc85fb000 (O)\n";
    assert(ghostlock::session::parse_kernelsu_modules_text(proc_modules_loading) ==
           KsuModuleState::Loading);
    const char *proc_modules_live =
        "kernelsu 217088 1 - Live 0xffffffedc85fb000\n";
    assert(ghostlock::session::parse_kernelsu_modules_text(proc_modules_live) ==
           KsuModuleState::Live);
    assert(ghostlock::session::parse_kernelsu_modules_text(
               "goodix_core 303104 0 - Live 0x0 (O)\n") == KsuModuleState::Absent);

    /* A probe result whose module is merely Loading is not module_visible. */
    ghostlock::session::HandoffProbeResult loading_only;
    loading_only.module_loading = true;
    assert(!loading_only.module_visible && !loading_only.ready());

    /* Issue #96: a stale regular file on disk must NEVER affect readiness.
     * Only messages arriving over the per-run pipe after our token count. */
    TempLogDir stale_dir = make_temp_log_dir(
        "[+] KernelSU module loaded\nHANDOFF-SUMMARY handoff=ok\n"
        "ENFORCE-RESTORE reason=handoff wrote=1 readback=1\n");

    auto make_policy = [] {
        ghostlock::session::HandoffPollPolicy p;
        p.module_poll_attempts = 0;
        p.enforce_poll_attempts = 3;
        p.enforce_poll_interval_ms = 0;
        p.log_poll_attempts = 3;
        p.log_poll_interval_ms = 0;
        return p;
    };
    const auto policy = make_policy();

    /* 1. Empty pipe next to a file full of stale success markers -> not ready. */
    {
        int rfd = -1, wfd = -1;
        std::string path, tok;
        assert(ghostlock::session::handoff_probe_channel_open(rfd, wfd, path, tok));
        assert(path.rfind("/proc/", 0) == 0 && tok.size() == 16);
        const auto r = ghostlock::session::handoff_probe_run(policy, rfd, tok);
        assert(!r.token_seen && !r.ksu_log_loaded && !r.handoff_ok && !r.ready() &&
               !r.enforce_ok);
        close(wfd);
        close(rfd);
    }

    /* 2. Wrong token and pre-token markers are ignored. */
    {
        int rfd = -1, wfd = -1;
        std::string path, tok;
        assert(ghostlock::session::handoff_probe_channel_open(rfd, wfd, path, tok));
        const std::string wrong =
            "[+] KernelSU module loaded\nHANDOFF-SUMMARY handoff=ok\n"
            "ENFORCE-RESTORE reason=handoff wrote=1\n"
            "HANDOFF-TOKEN=0000000000000000\n"
            "HANDOFF-TOKEN=" + tok + "\n";
        assert(write(wfd, wrong.data(), wrong.size()) == (ssize_t)wrong.size());
        const auto r = ghostlock::session::handoff_probe_run(policy, rfd, tok);
        assert(r.token_seen && !r.ksu_log_loaded && !r.handoff_ok && !r.ready());
        close(wfd);
        close(rfd);
    }

    /* 3. Correct token + post-token markers -> ready and enforce_ok. */
    {
        int rfd = -1, wfd = -1;
        std::string path, tok;
        assert(ghostlock::session::handoff_probe_channel_open(rfd, wfd, path, tok));
        const std::string good =
            "HANDOFF-TOKEN=" + tok + "\n"
            "[+] KernelSU module loaded\n"
            "HANDOFF-SUMMARY handoff=ok target=ksu idx=1\n"
            "ENFORCE-RESTORE reason=handoff before=0 wrote=1 readback=1\n";
        assert(write(wfd, good.data(), good.size()) == (ssize_t)good.size());
        const auto r = ghostlock::session::handoff_probe_run(policy, rfd, tok);
        assert(r.token_seen && r.ksu_log_loaded && r.handoff_ok && r.ready());
        assert(r.enforce_restored && r.enforce_ok);
        close(wfd);
        close(rfd);
    }

    /* 4. Module-not-loaded marker after token fails and never reports ready. */
    {
        int rfd = -1, wfd = -1;
        std::string path, tok;
        assert(ghostlock::session::handoff_probe_channel_open(rfd, wfd, path, tok));
        const std::string bad =
            "HANDOFF-TOKEN=" + tok + "\n[!] KernelSU module not loaded\n";
        assert(write(wfd, bad.data(), bad.size()) == (ssize_t)bad.size());
        const auto r = ghostlock::session::handoff_probe_run(policy, rfd, tok);
        assert(r.token_seen && r.ksu_log_failed && !r.ksu_log_loaded);
        close(wfd);
        close(rfd);
    }

    remove_temp_log_dir(stale_dir);
    puts("handoff_probe_test: ok");
    return 0;
}
