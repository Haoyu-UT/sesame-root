/* SPDX-License-Identifier: Apache-2.0 */
#include "support/umh_profile.h"

#include <stdint.h>
#include <string.h>

const char *const umh_profile_keys[] = {
    "text_base_delta", "exec_work", "work_func", "subprocess_info",
    "completion", "slide", "host", "carrier", "delivery", "slide_leak",
};
const size_t umh_profile_keys_count =
    sizeof(umh_profile_keys) / sizeof(umh_profile_keys[0]);

const char *const umh_profile_sub_keys[] = {
    "work", "complete", "path", "argv", "envp", "wait", "init",
    "cleanup", "data",
};
const size_t umh_profile_sub_keys_count =
    sizeof(umh_profile_sub_keys) / sizeof(umh_profile_sub_keys[0]);

const char *const umh_profile_comp_keys[] = {"done", "wait", "task_list"};
const size_t umh_profile_comp_keys_count =
    sizeof(umh_profile_comp_keys) / sizeof(umh_profile_comp_keys[0]);

const char *const umh_profile_host_keys[] = {
    "symbol", "restorable", "original",
};
const size_t umh_profile_host_keys_count =
    sizeof(umh_profile_host_keys) / sizeof(umh_profile_host_keys[0]);

const char *const umh_profile_orig_keys[] = {
    "func", "complete", "path", "argv", "envp", "wait", "init", "cleanup",
};
const size_t umh_profile_orig_keys_count =
    sizeof(umh_profile_orig_keys) / sizeof(umh_profile_orig_keys[0]);

const char *const umh_profile_host_names[] = {
    "key_gc", "binder", "netstamp", "bio_dirty",
};
const size_t umh_profile_host_names_count =
    sizeof(umh_profile_host_names) / sizeof(umh_profile_host_names[0]);

/* Reads a required u64 member (number or "0x..." string via gl_json_u64). */
static int read_u64(const struct gl_json_value *obj, const char *key,
                    uint64_t max_value, uint64_t *dst, const char **bad_field)
{
    const struct gl_json_value *v = gl_json_get(obj, key);
    unsigned long long value = 0;

    if (!v || v->type == GL_JSON_NULL)
    {
        if (bad_field) *bad_field = key;
        return -2;
    }
    if (gl_json_u64(v, &value) != 0 || value > max_value)
    {
        if (bad_field) *bad_field = key;
        return -1;
    }
    *dst = (uint64_t)value;
    return 0;
}

static int read_u32(const struct gl_json_value *obj, const char *key,
                    uint32_t *dst, const char **bad_field)
{
    uint64_t v = 0;
    int rc = read_u64(obj, key, 0xffffffffULL, &v, bad_field);

    if (rc != 0) return rc;
    *dst = (uint32_t)v;
    return 0;
}

int umh_profile_map(const struct gl_json_value *umh_obj,
                    struct umh_core_facts *out, const char **bad_field)
{
    static const char *const sub_keys[] = {
        "complete", "path", "argv", "envp", "wait", "init", "cleanup",
    };
    static const char *const orig_keys[] = {
        "func", "complete", "path", "argv", "envp", "wait", "init", "cleanup",
    };
    struct umh_core_facts f;
    const struct gl_json_value *sub, *comp, *hosts, *kg, *orig, *rnode;
    uint64_t symbol = 0;
    int restorable = 0, missing_core = 0;
    int rc = 0;

    memset(&f, 0, sizeof f);
    if (bad_field) *bad_field = NULL;
    if (!umh_obj || umh_obj->type != GL_JSON_OBJECT || !out)
    {
        if (bad_field) *bad_field = "umh";
        return -1;
    }

    if ((rc = read_u64(umh_obj, "exec_work", ~0ULL, &f.exec_work, bad_field)) != 0)
        goto done;
    if ((rc = read_u32(umh_obj, "work_func", &f.work_func, bad_field)) != 0)
        goto done;

    sub = gl_json_get(umh_obj, "subprocess_info");
    if (!sub || sub->type == GL_JSON_NULL)
    {
        missing_core = 1;
        sub = NULL;
    }
    else if (sub->type != GL_JSON_OBJECT)
    {
        if (bad_field) *bad_field = "subprocess_info";
        rc = -1;
        goto done;
    }

    comp = gl_json_get(umh_obj, "completion");
    if (!comp || comp->type == GL_JSON_NULL)
    {
        missing_core = 1;
        comp = NULL;
    }
    else if (comp->type != GL_JSON_OBJECT)
    {
        if (bad_field) *bad_field = "completion";
        rc = -1;
        goto done;
    }

    if (sub)
    {
        uint32_t *slots[] = {
            &f.sub_complete, &f.sub_path, &f.sub_argv, &f.sub_envp,
            &f.sub_wait, &f.sub_init, &f.sub_cleanup,
        };
        for (size_t k = 0; k < 7; k++)
        {
            int r = read_u32(sub, sub_keys[k], slots[k], bad_field);
            if (r == -1) { rc = -1; goto done; }
            if (r == -2) missing_core = 1;
        }
    }
    if (comp)
    {
        if ((rc = read_u32(comp, "task_list", &f.comp_task_list, bad_field)) != 0)
        {
            if (rc == -2) { missing_core = 1; rc = 0; }
            else goto done;
        }
    }

    hosts = gl_json_get(umh_obj, "host");
    if (!hosts || hosts->type == GL_JSON_NULL)
    {
        missing_core = 1;
        hosts = NULL;
    }
    else if (hosts->type != GL_JSON_OBJECT)
    {
        if (bad_field) *bad_field = "host";
        rc = -1;
        goto done;
    }

    kg = hosts ? gl_json_get(hosts, "key_gc") : NULL;
    if (!kg || kg->type == GL_JSON_NULL)
    {
        if (hosts) missing_core = 1;
        f.host.restorable = 0;
    }
    else if (kg->type != GL_JSON_OBJECT)
    {
        if (bad_field) *bad_field = "host.key_gc";
        rc = -1;
        goto done;
    }
    else
    {
        const struct gl_json_value *sv = gl_json_get(kg, "symbol");

        if (!sv || sv->type == GL_JSON_NULL)
        {
            missing_core = 1;
        }
        else
        {
            unsigned long long sval = 0;

            if (gl_json_u64(sv, &sval) != 0)
            {
                if (bad_field) *bad_field = "host.key_gc.symbol";
                rc = -1;
                goto done;
            }
            symbol = (uint64_t)sval;
        }
        f.host.symbol = symbol;

        rnode = gl_json_get(kg, "restorable");
        if (!rnode || rnode->type == GL_JSON_NULL)
        {
            missing_core = 1;
        }
        else if (gl_json_bool(rnode, &restorable) != 0)
        {
            if (bad_field) *bad_field = "host.key_gc.restorable";
            rc = -1;
            goto done;
        }
        f.host.restorable = (uint8_t)(restorable ? 1 : 0);

        orig = gl_json_get(kg, "original");
        if (orig && orig->type != GL_JSON_NULL)
        {
            if (orig->type != GL_JSON_OBJECT)
            {
                if (bad_field) *bad_field = "host.key_gc.original";
                rc = -1;
                goto done;
            }
            for (size_t i = 0; i < UMH_FIELD_COUNT; i++)
            {
                const struct gl_json_value *ov = gl_json_get(orig, orig_keys[i]);
                unsigned long long val = 0;

                if (!ov || ov->type == GL_JSON_NULL) continue;
                if (gl_json_u64(ov, &val) != 0)
                {
                    if (bad_field) *bad_field = orig_keys[i];
                    rc = -1;
                    goto done;
                }
                f.host.has[i] = 1;
                f.host.original[i] = (uint64_t)val;
            }
        }
    }

    if (missing_core || !f.host.restorable || f.host.symbol == 0)
        rc = -2;
    else
        rc = 0;

done:
    *out = f;
    return rc;
}
