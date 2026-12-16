#include "session/umh_handoff.h"

namespace ghostlock::session::umh_handoff {
    std::string shell_quote(std::string_view word) {
        std::string out;
        out.reserve(word.size() + 2);
        out.push_back('\'');
        for (const char c : word) {
            if (c == '\'') {
                out.append("'\\''");
            } else {
                out.push_back(c);
            }
        }
        out.push_back('\'');
        return out;
    }

    std::string pty_wrapper(std::string_view root_script_path,
                            std::string_view marker_path) {
        std::string out;
        out.reserve(160 + root_script_path.size() + marker_path.size());
        out.append("PATH=/system/bin:/system/xbin:/vendor/bin:/sbin:/bin\n");
        out.append("export PATH\n");
        out.append("TMPDIR=/data/local/tmp\n");
        out.append("export TMPDIR\n");
        out.append("echo ok > ");
        out.append(shell_quote(marker_path));
        out.push_back('\n');
        out.append("exec /system/bin/sh ");
        out.append(shell_quote(root_script_path));
        out.push_back('\n');
        return out;
    }
}
