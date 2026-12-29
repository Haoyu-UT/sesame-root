/* GhostLock — the run-contract document (`--run <run.json>`).
 *
 * One file carries the resolved profile (the canonical transport JSON every
 * backend reads) plus the run envelope: the selected operation (`mode`), the
 * endgame, the runner-filled runtime context (`work`), the ordered handoff
 * targets, the stage plan and the app's status-record switch. The backend
 * reads the envelope here; the profile mapper reads the profile keys from the
 * same text.
 */
#ifndef GHOSTLOCK_SESSION_RUN_DOCUMENT_HPP
#define GHOSTLOCK_SESSION_RUN_DOCUMENT_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ghostlock::session {
    /* One handoff attempt in the run's order (the HandoffWire entry, split). */
    struct RunHandoffTarget {
        std::string kind;    /* ksu | magisk */
        std::string package;
        std::string source;  /* staged payload path for the backend uid */
        std::string kmi;     /* KSU late-load KMI; empty for Magisk */
    };

    /* The runner-filled runtime context (`work`): paths a backend receives
     * instead of the old env/argv carriers. Nullable leaves are empty. */
    struct RunWork {
        bool present = false;
        std::string dir;
        std::string debug;
        std::string ksu_log;
        std::string run_dir;
        std::string tuning;
        std::string guard_assets;
    };

    struct RunDocument {
        /* The operation: ghostlock | dirtyfrag | dirtyfrag_stage for this
         * backend (timer | timer_kdp for libtimer). */
        std::string mode;
        /* handoff (default when absent) | shell */
        std::string endgame = "handoff";
        bool status_record = false;
        std::string handoff_options_kv = "CLEAN_LATE_LOAD='0'\n";
        RunWork work;
        std::vector<RunHandoffTarget> handoff_targets;
        /* mode dirtyfrag_stage: the page-cache stage plan and its variant. */
        std::string stage_plan;
        std::string stage_variant = "full";
    };

    /* Parse [path] into [out]. Returns 0, or -1 with one message in [err]. */
    int32_t parse_run_document_file(const char *path, RunDocument *out,
                                    char *err, size_t errlen);

    /* The newline-joined HandoffWire lines the runtime config and the root
     * script's sidecar consume: `kind|package|source|kmi`. */
    std::string handoff_targets_wire(const RunDocument &document);
} // namespace ghostlock::session

#endif
