#ifndef GHOSTLOCK_SESSION_UMH_HANDOFF_H
#define GHOSTLOCK_SESSION_UMH_HANDOFF_H

#include <string>
#include <string_view>

namespace ghostlock::session::umh_handoff {
    /* Single-quote a shell word safely (paths may contain quotes or spaces). */
    std::string shell_quote(std::string_view word);

    /* The payload written to the UMH pty master. The helper runs
     * `/system/bin/sh -c ". /dev/pts/N"` with an empty environment, so the
     * wrapper exports PATH/TMPDIR, drops the helper-entry marker, and execs the
     * real root script as a child whose `$0` is the script path (its `$0.conf`
     * sidecar then resolves). */
    std::string pty_wrapper(std::string_view root_script_path,
                            std::string_view marker_path);
}

#endif
