#include "session/run_document.hpp"

#include "profile/json.h"
#include "handoff/handoff_options.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <iterator>
#include <unistd.h>

namespace ghostlock::session {
    namespace {
        constexpr size_t kMaxRunDocument = 1U << 20;

        struct ctx {
            char *err;
            size_t errlen;
            bool failed;
        };

        bool fail(ctx &c, const char *fmt, ...) {
            va_list ap;

            if (c.err && c.errlen && !c.failed) {
                va_start(ap, fmt);
                vsnprintf(c.err, c.errlen, fmt, ap);
                va_end(ap);
            }
            c.failed = true;
            return false;
        }

        const gl_json_value *member(const gl_json_value *object, const char *key) {
            return gl_json_get(object, key);
        }

        bool null_or_absent(const gl_json_value *v) {
            return v == nullptr || v->type == GL_JSON_NULL;
        }

        bool want_object(const gl_json_value *v, const char *path, ctx &c) {
            if (v && v->type != GL_JSON_OBJECT) {
                return fail(c, "run: %s is not an object", path);
            }
            return true;
        }

        bool keys(const gl_json_value *v, const char *const *known, size_t count,
                  const char *path, ctx &c) {
            return gl_json_check_keys(v, known, count, path, c.err, c.errlen) == 0;
        }

        bool string_field(const gl_json_value *object, const char *key,
                          const char *path, std::string *out, bool required,
                          ctx &c) {
            const gl_json_value *v = object ? member(object, key) : nullptr;

            if (null_or_absent(v)) {
                if (required) return fail(c, "run: %s is required", path);
                out->clear();
                return true;
            }
            if (v->type != GL_JSON_STRING) {
                return fail(c, "run: %s is not a string", path);
            }
            *out = v->string;
            return true;
        }

        /* Paths are embedded in shell script text (sidecar, policy path);
         * refuse the bytes that would break out of a single-quoted string. */
        bool safe_text(const std::string &value) {
            return value.find('\'') == std::string::npos &&
                   value.find('\n') == std::string::npos &&
                   value.find('\r') == std::string::npos;
        }

        bool safe_wire(const std::string &value) {
            return safe_text(value) && value.find('|') == std::string::npos;
        }

        bool read_document(const char *path, std::string *out, ctx &c) {
            const int fd = open(path, O_RDONLY | O_CLOEXEC);

            if (fd < 0) {
                return fail(c, "run: cannot open %s (errno=%d)", path, errno);
            }
            std::string buffer(kMaxRunDocument, '\0');
            size_t used = 0;
            while (used < buffer.size()) {
                const ssize_t count = read(fd, buffer.data() + used,
                                           buffer.size() - used);
                if (count > 0) {
                    used += static_cast<size_t>(count);
                    continue;
                }
                if (count == 0) break;
                if (errno == EINTR) continue;
                const int saved = errno;
                close(fd);
                return fail(c, "run: cannot read %s (errno=%d)", path, saved);
            }
            close(fd);
            if (used == 0 || used == buffer.size()) {
                return fail(c, "run: %s is empty or exceeds %zu bytes", path,
                            kMaxRunDocument);
            }
            buffer.resize(used);
            *out = std::move(buffer);
            return true;
        }

        const char *const kWorkKeys[] = {
            "dir", "debug", "ksu_log", "run_dir", "tuning", "guard_assets",
        };
        const char *const kHandoffKeys[] = {"targets", "options"};
        const char *const kTargetKeys[] = {"kind", "package", "source", "kmi"};
        const char *const kStageKeys[] = {"plan", "variant"};

        bool parse_work(const gl_json_value *work, RunWork *out, ctx &c) {
            if (!keys(work, kWorkKeys, std::size(kWorkKeys), "work", c)) {
                return false;
            }
            out->present = true;
            if (!string_field(work, "dir", "work.dir", &out->dir, true, c)) {
                return false;
            }
            if (!safe_text(out->dir)) {
                return fail(c, "run: work.dir contains a quote or newline");
            }
            if (!string_field(work, "debug", "work.debug", &out->debug, false, c) ||
                !string_field(work, "ksu_log", "work.ksu_log", &out->ksu_log, false,
                              c) ||
                !string_field(work, "run_dir", "work.run_dir", &out->run_dir, false,
                              c) ||
                !string_field(work, "tuning", "work.tuning", &out->tuning, false,
                              c) ||
                !string_field(work, "guard_assets", "work.guard_assets",
                              &out->guard_assets, false, c)) {
                return false;
            }
            for (const std::string *value :
                 {&out->debug, &out->ksu_log, &out->run_dir, &out->tuning,
                  &out->guard_assets}) {
                if (!safe_text(*value)) {
                    return fail(c, "run: work paths contain a quote or newline");
                }
            }
            return true;
        }

        bool parse_handoff(const gl_json_value *handoff, RunDocument *out,
                           ctx &c) {
            if (!keys(handoff, kHandoffKeys, std::size(kHandoffKeys), "handoff",
                      c)) {
                return false;
            }
            char opt_buf[1024];
            char opt_err[256] = {};
            if (handoff_options_render_kv(member(handoff, "options"), opt_buf,
                                          sizeof(opt_buf), opt_err,
                                          sizeof(opt_err)) != 0) {
                return fail(c, "%s", opt_err[0] ? opt_err : "run: invalid handoff.options");
            }
            out->handoff_options_kv = opt_buf;

            const gl_json_value *targets = member(handoff, "targets");

            if (null_or_absent(targets)) {
                return true;
            }
            if (targets->type != GL_JSON_ARRAY) {
                return fail(c, "run: handoff.targets is not an array");
            }
            for (const gl_json_member *item = targets->members; item != nullptr;
                 item = item->next) {
                const gl_json_value *object = item->value;

                if (!object || object->type != GL_JSON_OBJECT) {
                    return fail(c, "run: handoff.targets entry is not an object");
                }
                if (!keys(object, kTargetKeys, std::size(kTargetKeys),
                          "handoff.targets[]", c)) {
                    return false;
                }
                RunHandoffTarget target;
                if (!string_field(object, "kind", "handoff.targets[].kind",
                                  &target.kind, true, c) ||
                    !string_field(object, "package",
                                  "handoff.targets[].package", &target.package,
                                  true, c) ||
                    !string_field(object, "source", "handoff.targets[].source",
                                  &target.source, true, c) ||
                    !string_field(object, "kmi", "handoff.targets[].kmi",
                                  &target.kmi, false, c)) {
                    return false;
                }
                if (target.kind != "ksu" && target.kind != "magisk") {
                    return fail(c,
                                "run: handoff target kind '%s' is not ksu|magisk",
                                target.kind.c_str());
                }
                if (target.package.empty() || target.source.empty()) {
                    return fail(c,
                                "run: handoff target package and source are required");
                }
                if (!safe_wire(target.kind) || !safe_wire(target.package) ||
                    !safe_wire(target.source) || !safe_wire(target.kmi)) {
                    return fail(c,
                                "run: handoff target contains '|', a quote or a newline");
                }
                out->handoff_targets.push_back(std::move(target));
            }
            return true;
        }

        bool parse_stage(const gl_json_value *stage, RunDocument *out, ctx &c) {
            if (!keys(stage, kStageKeys, std::size(kStageKeys), "stage", c)) {
                return false;
            }
            if (!string_field(stage, "plan", "stage.plan", &out->stage_plan, true,
                              c)) {
                return false;
            }
            std::string variant;
            if (!string_field(stage, "variant", "stage.variant", &variant, false,
                              c)) {
                return false;
            }
            if (!variant.empty()) out->stage_variant = variant;
            if (out->stage_variant != "full" && out->stage_variant != "noshell" &&
                out->stage_variant != "noscript" &&
                out->stage_variant != "aux-install" &&
                out->stage_variant != "laterestore") {
                return fail(c,
                            "run: stage.variant '%s' is not "
                            "full|noshell|noscript|aux-install|laterestore",
                            out->stage_variant.c_str());
            }
            if (!safe_text(out->stage_plan)) {
                return fail(c, "run: stage.plan contains a quote or newline");
            }
            return true;
        }
    } // namespace

    int32_t parse_run_document_file(const char *path, RunDocument *out,
                                    char *err, size_t errlen) {
        ctx c{err, errlen, false};

        if (err && errlen) err[0] = 0;
        if (!path || !out) {
            fail(c, "run: no document");
            return -1;
        }
        *out = RunDocument{};
        std::string text;
        if (!read_document(path, &text, c)) return -1;
        struct gl_json_document doc;
        if (gl_json_parse(text.data(), text.size(), &doc, err, errlen) != 0) {
            return -1;
        }
        bool ok = false;
        do {
            const gl_json_value *root = &doc.root;
            if (root->type != GL_JSON_OBJECT) {
                fail(c, "run: the document must be an object");
                break;
            }
            if (!string_field(root, "mode", "mode", &out->mode, true, c)) break;
            std::string endgame;
            if (!string_field(root, "endgame", "endgame", &endgame, false, c)) {
                break;
            }
            if (!endgame.empty()) out->endgame = endgame;
            if (out->endgame != "handoff" && out->endgame != "shell") {
                fail(c, "run: endgame '%s' is not handoff|shell",
                     out->endgame.c_str());
                break;
            }
            const gl_json_value *status = member(root, "status_record");
            if (!null_or_absent(status)) {
                int value = 0;
                if (gl_json_bool(status, &value) != 0) {
                    fail(c, "run: status_record is not a boolean");
                    break;
                }
                out->status_record = value != 0;
            }
            const gl_json_value *work = member(root, "work");
            if (!null_or_absent(work)) {
                if (!want_object(work, "work", c)) break;
                if (!parse_work(work, &out->work, c)) break;
            }
            const gl_json_value *handoff = member(root, "handoff");
            if (!null_or_absent(handoff)) {
                if (!want_object(handoff, "handoff", c)) break;
                if (!parse_handoff(handoff, out, c)) break;
            }
            const gl_json_value *stage = member(root, "stage");
            if (!null_or_absent(stage)) {
                if (!want_object(stage, "stage", c)) break;
                if (!parse_stage(stage, out, c)) break;
            }
            ok = true;
        } while (false);
        gl_json_free(&doc);
        return ok ? 0 : -1;
    }

    std::string handoff_targets_wire(const RunDocument &document) {
        std::string wire;

        for (size_t i = 0; i < document.handoff_targets.size(); ++i) {
            const auto &target = document.handoff_targets[i];
            if (!wire.empty()) wire += '\n';
            wire += target.kind + "|" + target.package + "|" + target.source + "|" +
                    target.kmi;
        }
        return wire;
    }
} // namespace ghostlock::session
