#ifndef HANDOFF_OPTIONS_H
#define HANDOFF_OPTIONS_H

#include <stddef.h>

#include "../profile/json.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Validate a run.json `handoff.options` object (NULL or JSON null = absent) and
 * render the canonical `$0.conf` parameter-file block with explicit defaults
 * and deterministic key order (`KEY='0'\n` / `KEY='1'\n`).
 * Returns 0 on success, -1 on unknown key or non-boolean value (`err` filled).
 */
int handoff_options_render_kv(const struct gl_json_value *options_obj,
                              char *out, size_t out_size,
                              char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif
