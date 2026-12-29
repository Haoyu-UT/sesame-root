#include "handoff_options.h"

#include <stdio.h>
#include <string.h>

int handoff_options_render_kv(const struct gl_json_value *options_obj,
                              char *out, size_t out_size,
                              char *err, size_t errlen) {
    static const char *const keys[] = {"clean_late_load"};
    int clean = 0;
    int n;

    if (!out || out_size < 32) {
        if (err && errlen) snprintf(err, errlen, "handoff.options buffer too small");
        return -1;
    }
    out[0] = '\0';
    if (!options_obj || options_obj->type == GL_JSON_NULL) {
        n = snprintf(out, out_size, "CLEAN_LATE_LOAD='0'\n");
        return (n > 0 && (size_t)n < out_size) ? 0 : -1;
    }
    if (options_obj->type != GL_JSON_OBJECT) {
        if (err && errlen) snprintf(err, errlen, "run: handoff.options is not an object");
        return -1;
    }
    if (gl_json_check_keys(options_obj, keys, sizeof(keys) / sizeof(keys[0]),
                           "run: handoff.options", err, errlen) != 0) {
        return -1;
    }
    const struct gl_json_value *v = gl_json_get(options_obj, "clean_late_load");
    if (v && v->type != GL_JSON_NULL) {
        if (gl_json_bool(v, &clean) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "run: handoff.options.clean_late_load is not a boolean");
            return -1;
        }
    }
    n = snprintf(out, out_size, "CLEAN_LATE_LOAD='%d'\n", clean ? 1 : 0);
    return (n > 0 && (size_t)n < out_size) ? 0 : -1;
}
