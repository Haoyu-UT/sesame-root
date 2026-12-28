#ifndef GHOSTLOCK_HANDOFF_PROBE_HPP
#define GHOSTLOCK_HANDOFF_PROBE_HPP

#include <cstdint>
#include <string_view>

namespace ghostlock::session {
    /* State of the kernelsu entry in /proc/modules. A COMING module is listed
     * as Loading while kernelsu_init() is still running, so only Live counts
     * as loaded. */
    enum class KsuModuleState : uint8_t {
        Absent = 0,
        Loading = 1,
        Live = 2,
        Other = 3,
    };

    /* Parse one /proc/modules line (Absent when it is not the kernelsu entry)
     * or a whole /proc/modules text. Field 5 (index 4) is the state; later
     * fields can hold a taint marker like `(O)`. */
    KsuModuleState parse_kernelsu_modules_line(std::string_view line) noexcept;
    KsuModuleState parse_kernelsu_modules_text(std::string_view content) noexcept;

    /* Post-exploit handoff probe results. `module_visible` means Live (never
     * Loading); `module_loading` is informational. `ready()` stays true on the
     * log/handoff markers, which the root script now emits only after Live. */
    struct HandoffProbeResult {
        bool module_visible = false;
        bool module_loading = false;
        bool ksu_log_loaded = false;
        bool ksu_log_failed = false;
        bool enforce_ok = false;
        bool handoff_ok = false;
        bool handoff_failed = false;

        [[nodiscard]] bool ready() const noexcept {
            return module_visible || ksu_log_loaded || handoff_ok;
        }
    };

    /* Poll policy from TargetProfile.execution plus the legacy log cadence. */
    struct HandoffPollPolicy {
        uint32_t module_poll_attempts = 0;
        uint32_t module_poll_interval_ms = 0;
        uint32_t enforce_poll_attempts = 0;
        uint32_t enforce_poll_interval_ms = 0;
        uint32_t log_poll_attempts = 60;
        uint32_t log_poll_interval_ms = 500;
    };

    /* /proc/modules state of the kernelsu entry, and true when it is Live. */
    KsuModuleState kernelsu_module_state() noexcept;
    bool kernelsu_module_visible() noexcept;

    /* Re-scan the root-side log; markers accumulate into loaded/failed. */
    bool scan_ksu_log(std::string_view path, bool &loaded, bool &failed) noexcept;

    /* Re-scan the root-side log for the manager-agnostic handoff summary. */
    bool scan_handoff_log(std::string_view path, bool &ok, bool &failed) noexcept;

    /* Run the module, log and enforce polls with the given policy. The log path
 * is the per-run file produced by the root script (U01-S14); the root script
 * and this probe must receive the same resolved path. */
    HandoffProbeResult handoff_probe_run(const HandoffPollPolicy &policy,
                                         std::string_view ksu_log_path) noexcept;
} // namespace ghostlock::session

#endif
