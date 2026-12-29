/* Host test for the run-contract document parser (`--run <run.json>`): the
 * envelope fields, the handoff-target wire form and the refusals. */
#include "session/run_document.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

namespace session = ghostlock::session;

static int parse_text(const std::string &text, session::RunDocument *out,
                      std::string *err) {
    char path[] = "/tmp/ghostlock-run-doc-XXXXXX";
    const int fd = mkstemp(path);

    if (fd < 0) return -99;
    if (write(fd, text.data(), text.size()) != static_cast<ssize_t>(text.size())) {
        close(fd);
        unlink(path);
        return -98;
    }
    close(fd);
    char message[256] = {};
    const int rc = session::parse_run_document_file(path, out, message, sizeof message);
    *err = message;
    unlink(path);
    return rc;
}

int main() {
    session::RunDocument doc;
    std::string err;
    const std::string full = R"({
  "schema_version": 4,
  "release": "5.10.236-test",
  "mode": "ghostlock",
  "endgame": "handoff",
  "backend": "libghostlock.so",
  "status_record": true,
  "safe_mode": false,
  "work": {
    "dir": "/data/local/tmp/work",
    "debug": "/data/local/tmp/work/debug",
    "ksu_log": "/data/local/tmp/work/ksu.log",
    "run_dir": null,
    "tuning": null,
    "guard_assets": "/data/local/tmp/work/guard-helper"
  },
  "handoff": {
    "targets": [
      {"kind": "ksu", "package": "me.weishu.kernelsu",
       "source": "/data/local/tmp/work/ksu-0", "kmi": "android12-5.10"},
      {"kind": "magisk", "package": "com.topjohnwu.magisk",
       "source": "/data/local/tmp/work/magiskbin", "kmi": null}
    ]
  }
})";
    if (parse_text(full, &doc, &err) != 0) {
        std::fprintf(stderr, "full doc refused: %s\n", err.c_str());
        return 1;
    }
    if (doc.mode != "ghostlock" || doc.endgame != "handoff" || !doc.status_record) {
        std::fprintf(stderr, "bad envelope fields\n");
        return 1;
    }
    if (!doc.work.present || doc.work.dir != "/data/local/tmp/work" ||
        doc.work.debug != "/data/local/tmp/work/debug" ||
        doc.work.ksu_log != "/data/local/tmp/work/ksu.log" ||
        !doc.work.run_dir.empty() || !doc.work.tuning.empty() ||
        doc.work.guard_assets != "/data/local/tmp/work/guard-helper") {
        std::fprintf(stderr, "bad work block\n");
        return 1;
    }
    if (doc.handoff_targets.size() != 2 ||
        doc.handoff_targets[0].kind != "ksu" ||
        doc.handoff_targets[0].kmi != "android12-5.10" ||
        doc.handoff_targets[1].kind != "magisk" ||
        !doc.handoff_targets[1].kmi.empty()) {
        std::fprintf(stderr, "bad handoff targets\n");
        return 1;
    }
    const std::string wire = session::handoff_targets_wire(doc);
    if (wire != "ksu|me.weishu.kernelsu|/data/local/tmp/work/ksu-0|android12-5.10\n"
                "magisk|com.topjohnwu.magisk|/data/local/tmp/work/magiskbin|") {
        std::fprintf(stderr, "bad wire: %s\n", wire.c_str());
        return 1;
    }

    /* Default endgame is handoff; a stage block is carried for the stage. */
    const std::string stage = R"({
  "mode": "dirtyfrag_stage",
  "stage": {"plan": "/work/plan.json", "variant": "noshell"}
})";
    if (parse_text(stage, &doc, &err) != 0) {
        std::fprintf(stderr, "stage doc refused: %s\n", err.c_str());
        return 1;
    }
    if (doc.endgame != "handoff" || doc.stage_plan != "/work/plan.json" ||
        doc.stage_variant != "noshell" || doc.work.present ||
        !doc.handoff_targets.empty()) {
        std::fprintf(stderr, "bad stage doc\n");
        return 1;
    }

    auto refused = [&](const std::string &text, const char *why) {
        if (parse_text(text, &doc, &err) == 0) {
            std::fprintf(stderr, "should refuse: %s\n", why);
            return false;
        }
        return true;
    };
    if (!refused(R"({"mode":"ghostlock","endgame":"reboot"})", "bad endgame")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"targets":[{"kind":"su","package":"x","source":"/y","kmi":null}]}})", "bad kind")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"targets":[{"kind":"ksu","source":"/y","kmi":null}]}})", "missing package")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"targets":[{"kind":"ksu","package":"a|b","source":"/y","kmi":null}]}})", "pipe in wire field")) return 1;
    if (!refused(R"({"mode":"ghostlock","work":{"dir":"/a'b"}})", "quote in work dir")) return 1;
    if (!refused(R"({"mode":"dirtyfrag_stage","stage":{"plan":"/p","variant":"weird"}})", "bad variant")) return 1;
    if (!refused(R"({"mode":5})", "mode not a string")) return 1;
    if (!refused(R"({"mode":"ghostlock","work":{"debug":"/d"}})", "work without dir")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"options":{"clean_late_load":"yes"}}})", "non-bool handoff.options.clean_late_load")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"options":{"clean_late_load":1}}})", "integer handoff.options.clean_late_load")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"options":{"unknown":true}}})", "unknown handoff.options key")) return 1;
    if (!refused(R"({"mode":"ghostlock","handoff":{"options":true}})", "non-object handoff.options")) return 1;
    if (parse_text(R"({"mode":"ghostlock","handoff":{"options":{"clean_late_load":true}}})", &doc, &err) != 0 ||
        doc.handoff_options_kv != "CLEAN_LATE_LOAD='1'\n") {
        std::fprintf(stderr, "handoff.options.clean_late_load=true did not render '1': %s\n", doc.handoff_options_kv.c_str());
        return 1;
    }
    if (parse_text(R"({"mode":"ghostlock","handoff":{"targets":[],"options":{"clean_late_load":false}}})", &doc, &err) != 0 ||
        doc.handoff_options_kv != "CLEAN_LATE_LOAD='0'\n") {
        std::fprintf(stderr, "handoff.options explicit false did not render '0'\n");
        return 1;
    }
    if (parse_text(R"({"mode":"ghostlock"})", &doc, &err) != 0 ||
        doc.handoff_options_kv != "CLEAN_LATE_LOAD='0'\n") {
        std::fprintf(stderr, "absent handoff.options did not default false\n");
        return 1;
    }

    session::RunDocument missing;
    char message[256] = {};
    if (session::parse_run_document_file("/nonexistent/run.json", &missing,
                                         message, sizeof message) == 0) {
        std::fprintf(stderr, "missing file accepted\n");
        return 1;
    }
    return 0;
}
