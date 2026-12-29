#include <cerrno>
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

    bool loaded = false;
    bool failed = false;
    assert(!ghostlock::session::scan_ksu_log("/nonexistent/.ghostlock_ksu.log",
                                             loaded, failed));
    assert(!loaded && !failed);

    TempLogDir loaded_dir = make_temp_log_dir(
        "[*] unrelated\n[+] KernelSU module loaded\n");
    loaded = false;
    failed = false;
    assert(ghostlock::session::scan_ksu_log(loaded_dir.log_path, loaded, failed));
    assert(loaded && !failed);

    TempLogDir already_dir = make_temp_log_dir("[+] KernelSU already loaded\n");
    loaded = false;
    failed = false;
    assert(ghostlock::session::scan_ksu_log(already_dir.log_path, loaded, failed));
    assert(loaded && !failed);

    TempLogDir failed_dir = make_temp_log_dir("[!] KernelSU module not loaded\n");
    loaded = false;
    failed = false;
    assert(ghostlock::session::scan_ksu_log(failed_dir.log_path, loaded, failed));
    assert(!loaded && failed);

    /* Both markers accumulate independently, mirroring the legacy scan. */
    TempLogDir both_dir = make_temp_log_dir(
        "[!] KernelSU module not loaded\n[+] KernelSU already loaded\n");
    loaded = false;
    failed = false;
    assert(ghostlock::session::scan_ksu_log(both_dir.log_path, loaded, failed));
    assert(loaded && failed);

    /* A zero policy performs no poll and no sleep. */
    ghostlock::session::HandoffPollPolicy idle_policy;
    idle_policy.module_poll_attempts = 0;
    idle_policy.enforce_poll_attempts = 0;
    idle_policy.log_poll_attempts = 0;
    const ghostlock::session::HandoffProbeResult idle =
            handoff_probe_run(idle_policy, loaded_dir.log_path);
    assert(!idle.module_visible && !idle.ksu_log_loaded &&
           !idle.ksu_log_failed && !idle.enforce_ok && !idle.ready());

    /* The log marker wins without any module visibility, and the default
   * enforce cadence probes once. */
    ghostlock::session::HandoffPollPolicy policy;
    policy.module_poll_attempts = 0;
    policy.enforce_poll_attempts = 1;
    policy.enforce_poll_interval_ms = 0;
    policy.log_poll_attempts = 1;
    policy.log_poll_interval_ms = 0;
    const ghostlock::session::HandoffProbeResult probe =
            handoff_probe_run(policy, loaded_dir.log_path);
    assert(!probe.module_visible);
    assert(probe.ksu_log_loaded && !probe.ksu_log_failed);
    assert(probe.ready());
    errno = 0;
    if (access("/sys/fs/selinux/enforce", F_OK) != 0) {
        const int e = errno;
        if (e == EACCES || e == EPERM) {
            /* Permission-denied open means enforcing. */
            assert(probe.enforce_ok);
        } else {
            /* ENOENT (host without selinuxfs) is absence, not enforcing. */
            assert(!probe.enforce_ok);
        }
    }

    /* A missing per-run log leaves the log probes false. */
    const ghostlock::session::HandoffProbeResult missing = handoff_probe_run(
        policy, "/nonexistent-home/.ghostlock_ksu.log");
    assert(!missing.ksu_log_loaded && !missing.ksu_log_failed);
    assert(!missing.ready());

    remove_temp_log_dir(loaded_dir);
    remove_temp_log_dir(already_dir);
    remove_temp_log_dir(failed_dir);
    remove_temp_log_dir(both_dir);

    puts("handoff_probe_test: ok");
    return 0;
}
