#include "host_attack_script.hpp"
#include "session/handoff_probe.hpp"

/* Host stubs for the KernelSU handoff probe: no /proc scan, no su probe.
 * handoff_probe_run reports ready per the script so the data flow reaches
 * StageResult::Done. */
namespace ghostlock::session {
    bool kernelsu_module_visible() noexcept { return false; }


    HandoffProbeResult handoff_probe_run(const HandoffPollPolicy &policy,
                                         int report_read_fd,
                                         std::string_view expected_token) noexcept {
        (void) policy;
        (void) report_read_fd;
        (void) expected_token;
        HandoffProbeResult result{};
        result.module_visible = host::script().handoff_ready;
        result.token_seen = result.module_visible;
        if (host::script().handoff_ready) result.enforce_ok = true;
        return result;
    }
} // namespace ghostlock::session
