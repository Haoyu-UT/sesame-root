#include "session/umh_handoff.h"

#include <cstdio>
#include <string>

using ghostlock::session::umh_handoff::pty_wrapper;
using ghostlock::session::umh_handoff::shell_quote;

int main() {
    if (shell_quote("/tmp/a b") != "'/tmp/a b'") return 1;
    if (shell_quote("/tmp/it's") != "'/tmp/it'\\''s'") return 1;
    const std::string wrapper =
            pty_wrapper("/data/user/0/com.sesame.app/files/.ghostlock_root.sh",
                        "/data/user/0/com.sesame.app/files/.umh-stage-ok");
    const std::string expected =
            "PATH=/system/bin:/system/xbin:/vendor/bin:/sbin:/bin\n"
            "export PATH\n"
            "TMPDIR=/data/local/tmp\n"
            "export TMPDIR\n"
            "echo ok > '/data/user/0/com.sesame.app/files/.umh-stage-ok'\n"
            "exec /system/bin/sh '/data/user/0/com.sesame.app/files/.ghostlock_root.sh'\n";
    if (wrapper != expected) {
        std::fprintf(stderr, "unexpected wrapper:\n%s", wrapper.c_str());
        return 1;
    }
    std::puts("umh_handoff_test: ok");
    return 0;
}
