#include "handoff/handoff_options.h"

#include <stdio.h>
#include <string.h>

static int render_text(const char *json, char *out, size_t out_size,
                       char *err, size_t errlen) {
    struct gl_json_document doc;
    const struct gl_json_value *obj = NULL;
    int rc;

    if (gl_json_parse(json, strlen(json), &doc, err, errlen) != 0) {
        snprintf(err, errlen, "test json parse failed");
        return -1;
    }
    if (doc.root.type == GL_JSON_OBJECT) {
        obj = gl_json_get(&doc.root, "options");
    } else {
        obj = &doc.root;
    }
    rc = handoff_options_render_kv(obj, out, out_size, err, errlen);
    gl_json_free(&doc);
    return rc;
}

int main(void) {
    char out[1024];
    char err[256];

    /* options_obj NULL */
    if (handoff_options_render_kv(NULL, out, sizeof(out), err, sizeof(err)) != 0 ||
        strcmp(out, "CLEAN_LATE_LOAD='0'\n") != 0) {
        fprintf(stderr, "NULL options default failed: %s\n", out);
        return 1;
    }
    if (render_text("{\"options\":{\"clean_late_load\":true}}", out, sizeof(out), err, sizeof(err)) != 0 ||
        strcmp(out, "CLEAN_LATE_LOAD='1'\n") != 0) {
        fprintf(stderr, "true render failed: %s\n", out);
        return 1;
    }
    if (render_text("{\"options\":{\"clean_late_load\":false}}", out, sizeof(out), err, sizeof(err)) != 0 ||
        strcmp(out, "CLEAN_LATE_LOAD='0'\n") != 0) {
        fprintf(stderr, "false render failed: %s\n", out);
        return 1;
    }
    if (render_text("{\"options\":{}}", out, sizeof(out), err, sizeof(err)) != 0 ||
        strcmp(out, "CLEAN_LATE_LOAD='0'\n") != 0) {
        fprintf(stderr, "empty object default failed: %s\n", out);
        return 1;
    }
    if (render_text("{\"options\":null}", out, sizeof(out), err, sizeof(err)) != 0 ||
        strcmp(out, "CLEAN_LATE_LOAD='0'\n") != 0) {
        fprintf(stderr, "null options default failed: %s\n", out);
        return 1;
    }
    if (render_text("{\"options\":{\"clean_late_load\":\"yes\"}}", out, sizeof(out), err, sizeof(err)) == 0) {
        fprintf(stderr, "string 'yes' was accepted\n");
        return 1;
    }
    if (render_text("{\"options\":{\"clean_late_load\":1}}", out, sizeof(out), err, sizeof(err)) == 0) {
        fprintf(stderr, "integer 1 was accepted\n");
        return 1;
    }
    if (render_text("{\"options\":{\"clean_late_load\":true,\"unknown\":true}}", out, sizeof(out), err, sizeof(err)) == 0) {
        fprintf(stderr, "unknown option key was accepted\n");
        return 1;
    }
    printf("handoff_options_test: all cases passed\n");
    return 0;
}
