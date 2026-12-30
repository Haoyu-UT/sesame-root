/* Host test for the 98260 timer tool's document mapper. The document carries
 * the facts of the real 6.1.138 asset, so the computed VAs are the ones the
 * device profile states. */
#include "profile_fields.h"

#include <cstdio>
#include <cstring>

#include <string>

namespace {
    const char *kDocument = R"JSON({
  "schema_version": 4,
  "release": "6.1.138-android14-11-g44bda9e8f6e9-ab13792638",
  "kernel": {
    "image_base": "0xffffffc008000000",
    "symbols": {
      "init_task": null,
      "init_cred": null,
      "root_task_group": null,
      "empty_zero_page": null,
      "selinux_state": "0x22293d0",
      "selinux_blob_sizes": null,
      "security_hook_heads": null,
      "nf_logger": null,
      "loggers_0_1": null,
      "boot_id": null,
      "panic_on_warn": "0x1fdae08",
      "root_user": "0x2000740",
      "init_user_ns": "0x20004b0",
      "init_ucounts": "0x2001fc8",
      "init_groups": "0x2001a60",
      "sig_enforce": null
    },
    "struct": {
      "task": {
        "prio": null, "normal_prio": null, "sched_task_group": null,
        "pi_lock": null, "pi_waiters": null, "pi_top_task": null,
        "pi_blocked_on": null, "pid": null, "tgid": null,
        "atomic_flags": null, "real_cred": null, "cred": 2104,
        "comm": null, "tasks": null, "seccomp": null
      },
      "cred": {
        "copy_size": 128,
        "usage": { "offset": null, "size": 4, "value": 1 },
        "uid": 4, "security": 120, "security_sid": 4,
        "caps": { "offset": 40, "count": 5, "mask": "0xffffffffffffffff" },
        "refs": {
          "user": { "offset": 128, "image": null },
          "user_ns": { "offset": 136, "image": null },
          "ucounts": { "offset": 144, "image": null },
          "group_info": { "offset": 152, "image": null }
        }
      },
      "waiter": null,
      "rt_mutex": null,
      "selinux_state": null
    },
    "heap": null,
    "dirtyfrag": null,
    "kdp": false
  },
  "ghostlock": null,
  "timer": {
    "trigger": "killable",
    "match_bits": 21,
    "sites": {
      "timer": { "offset": "0x191af8" },
      "task_alloc": { "low_bits": "0xab680" }
    },
    "object_size": 264,
    "task_alloc_size": 4800,
    "node_offset": 120,
    "cred": { "request_size": 176, "alloc_size": 192 },
    "trace": { "gfp": { "offset": 24, "size": 8 } }
  }
}
)JSON";

    bool replace_all(std::string *text, const std::string &from,
                     const std::string &to) {
        const size_t at = text->find(from);

        if (at == std::string::npos) return false;
        text->replace(at, from.size(), to);
        return true;
    }

    int parse(const std::string &document, struct timer_profile *out) {
        char err[256] = {};

        return timer_profile_parse(document.data(), document.size(), out, err,
                                   sizeof(err));
    }
} // namespace

int32_t main(void) {
    struct timer_profile profile;
    std::string document(kDocument);

    if (parse(document, &profile) != 0) {
        std::fputs("the base timer document did not decode\n", stderr);
        return 1;
    }
    if (std::strcmp(profile.release,
                    "6.1.138-android14-11-g44bda9e8f6e9-ab13792638") != 0 ||
        profile.kb.release != profile.release) {
        std::fputs("release did not carry over\n", stderr);
        return 1;
    }
    if (profile.trigger != 1 || !profile.has_fake || !profile.has_cred ||
        !profile.has_trace) {
        std::fputs("presence flags wrong\n", stderr);
        return 1;
    }
    if (profile.kb.static_timer_site != 0xffffffc008191af8ULL ||
        profile.kb.timer_site_low21 != 0x191af8ULL ||
        profile.kb.copy_process_low21 != 0xab680ULL) {
        std::fputs("timer sites wrong\n", stderr);
        return 1;
    }
    if (profile.kb.selinux_state != 0xffffffc00a2293d0ULL ||
        profile.kb.panic_on_warn != 0xffffffc009fdae08ULL ||
        profile.kb.root_user != 0xffffffc00a000740ULL ||
        profile.kb.init_user_ns != 0xffffffc00a0004b0ULL ||
        profile.kb.init_ucounts != 0xffffffc00a001fc8ULL ||
        profile.kb.init_groups != 0xffffffc00a001a60ULL) {
        std::fputs("symbol VAs wrong\n", stderr);
        return 1;
    }
    if (profile.sig_enforce != 0) {
        std::fputs("a null sig_enforce did not resolve to 0\n", stderr);
        return 1;
    }
    {
        std::string sig(kDocument);
        struct timer_profile stated;

        if (!replace_all(&sig, "\"sig_enforce\": null",
                         "\"sig_enforce\": \"0x245dc60\"") ||
            parse(sig, &stated) != 0 ||
            stated.sig_enforce != 0xffffffc00a45dc60ULL) {
            std::fputs("sig_enforce did not resolve to its VA\n", stderr);
            return 1;
        }
    }
    if (profile.kb.off_task_cred != 2104 || profile.kb.cred_req != 176 ||
        profile.kb.cred_alloc != 192 || profile.kb.timer_alloc != 264 ||
        profile.kb.task_alloc_bytes != 4800 || profile.kb.cred_uid_off != 4) {
        std::fputs("object sizes/offsets wrong\n", stderr);
        return 1;
    }
    if (profile.safe_mode != 0) {
        std::fputs("absent safe_mode did not default to 0\n", stderr);
        return 1;
    }
    {
        std::string sm(kDocument);
        struct timer_profile sm_on;
        struct timer_profile sm_bad;

        if (!replace_all(&sm, "\"schema_version\": 4,",
                         "\"schema_version\": 4, \"safe_mode\": true,") ||
            parse(sm, &sm_on) != 0 || sm_on.safe_mode != 1) {
            std::fputs("safe_mode true did not parse as 1\n", stderr);
            return 1;
        }
        std::string bad(kDocument);
        if (!replace_all(&bad, "\"schema_version\": 4,",
                         "\"schema_version\": 4, \"safe_mode\": \"yes\",") ||
            parse(bad, &sm_bad) == 0) {
            std::fputs("non-boolean safe_mode was not refused\n", stderr);
            return 1;
        }
    }
    if (profile.cred.usage_size != 4 || profile.cred.caps_offset != 40 ||
        profile.cred.caps_count != 5 || profile.cred.security_offset != 120 ||
        profile.cred.user_offset != 128 ||
        profile.cred.user_ns_offset != 136 ||
        profile.cred.ucounts_offset != 144 ||
        profile.cred.group_info_offset != 152 || profile.cred.sid_offset != 4) {
        std::fputs("cred overlay wrong\n", stderr);
        return 1;
    }
    if (profile.trace.page_gfp_offset != 24 || profile.trace.page_gfp_size != 8 ||
        profile.timer_node_off != 120) {
        std::fputs("trace/node layout wrong\n", stderr);
        return 1;
    }
    if (profile.selinux_enforcing_off != 0 ||
        profile.selinux_initialized_off != 2) {
        std::fputs("selinux field defaults wrong\n", stderr);
        return 1;
    }
    {
        std::string doc(kDocument);

        if (!replace_all(&doc, "\"ghostlock\": null",
                         "\"ghostlock\": {\"anchor\": {\"scratch\": \"0x2a3a600\"}}") ||
            !replace_all(&doc, "\"selinux_state\": null",
                         "\"selinux_state\": {\"enforcing\": 0, \"initialized\": 2}")) {
            std::fputs("selinux/anchor mutation did not apply\n", stderr);
            return 1;
        }
        struct timer_profile stated;
        if (parse(doc, &stated) != 0 ||
            stated.selinux_enforcing_off != 0 ||
            stated.selinux_initialized_off != 2) {
            std::fputs("selinux block decode wrong\n", stderr);
            return 1;
        }
        std::string rel66(kDocument);
        std::string rel54(kDocument);
        if (!replace_all(&rel66,
                         "6.1.138-android14-11-g44bda9e8f6e9-ab13792638",
                         "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k") ||
            !replace_all(&rel54,
                         "6.1.138-android14-11-g44bda9e8f6e9-ab13792638",
                         "5.4.233-android12-9-g000000000000-ab00000000")) {
            std::fputs("release mutation did not apply\n", stderr);
            return 1;
        }
        struct timer_profile p66;
        struct timer_profile p54;
        if (parse(rel66, &p66) != 0 || p66.selinux_enforcing_off != 0 ||
            p66.selinux_initialized_off != 1 || parse(rel54, &p54) != 0 ||
            p54.selinux_enforcing_off != 1 || p54.selinux_initialized_off != 2) {
            std::fputs("selinux release defaults wrong\n", stderr);
            return 1;
        }
    }

    /* The real-only shape: no image_base and no symbols, so no fake group,
     * but the real path's facts stay. */
    {
        std::string simple(kDocument);
        const size_t begin = simple.find("\"symbols\"");
        const size_t end = simple.find("\"struct\"");
        if (begin == std::string::npos || end == std::string::npos) {
            std::fputs("symbols not found\n", stderr);
            return 1;
        }
        simple.replace(begin, end - begin, "\"symbols\": null, ");
        if (!replace_all(&simple, "\"image_base\": \"0xffffffc008000000\"",
                         "\"image_base\": null")) {
            std::fputs("image_base mutation did not apply\n", stderr);
            return 1;
        }
        struct timer_profile other;
        if (parse(simple, &other) != 0) {
            std::fputs("the real-only document was refused\n", stderr);
            return 1;
        }
        if (other.has_fake || other.kb.static_timer_site != 0 ||
            other.kb.selinux_state != 0 || !other.has_cred) {
            std::fputs("real-only decode wrong\n", stderr);
            return 1;
        }
    }

    /* Refusals: a null timer block, a wrong match width, an unknown key. */
    {
        std::string no_timer(kDocument);
        std::string bits(kDocument);
        std::string unknown(kDocument);
        std::string kdp(kDocument);

        /* The timer block is the document's last member: replace its whole
         * object with null, leaving the root's braces intact. */
        const size_t key = no_timer.find("\"timer\": {");
        const size_t root_close = no_timer.rfind('}');
        const size_t timer_close = root_close == std::string::npos
                                       ? std::string::npos
                                       : no_timer.rfind('}', root_close - 1);
        if (key == std::string::npos || timer_close == std::string::npos ||
            timer_close < key) {
            std::fputs("the timer block was not found\n", stderr);
            return 1;
        }
        no_timer.replace(key, timer_close - key + 1, "\"timer\": null");
        if (!replace_all(&bits, "\"match_bits\": 21", "\"match_bits\": 20") ||
            !replace_all(&unknown, "\"object_size\": 264",
                         "\"object_size\": 264, \"bogus\": 1") ||
            !replace_all(&kdp, "\"kdp\": false", "\"kdp\": true")) {
            std::fputs("mutation did not apply\n", stderr);
            return 1;
        }
        struct timer_profile other;
        char err[256] = {};

        if (timer_profile_parse(no_timer.data(), no_timer.size(), &other, err,
                                sizeof(err)) == 0 ||
            err[0] == 0) {
            std::fputs("a null timer block was accepted\n", stderr);
            return 1;
        }
        err[0] = 0;
        if (timer_profile_parse(bits.data(), bits.size(), &other, err,
                                sizeof(err)) == 0 ||
            err[0] == 0) {
            std::fputs("a 20-bit match width was accepted\n", stderr);
            return 1;
        }
        err[0] = 0;
        if (timer_profile_parse(unknown.data(), unknown.size(), &other, err,
                                sizeof(err)) == 0 ||
            err[0] == 0) {
            std::fputs("an unknown timer key was accepted\n", stderr);
            return 1;
        }
        err[0] = 0;
        if (timer_profile_parse(kdp.data(), kdp.size(), &other, err,
                                sizeof(err)) == 0 ||
            err[0] == 0) {
            std::fputs("a KDP timer profile was accepted\n", stderr);
            return 1;
        }
    }

    std::puts("timer profile test passed");
    /* KDP-safe pipe + umh document: accepted only with every fact. */
    {
        std::string kdp(kDocument);
        replace_all(&kdp, "  \"kernel\": {", "  \"devices\": { \"gts10u\": { \"phys\": { \"load\": \"0x40000000\", \"offset\": \"0x40000000\" } } },\n  \"kernel\": {");
        replace_all(&kdp, "\"kdp\": false",
            "\"kdp\": true, \"pipe\": {"
            "\"anon_pipe_buf_ops\": \"0x1168c10\", \"info_size\": 184,"
            "\"info_alloc\": 192, \"bufs\": 168, \"head\": 96, \"tail\": 100,"
            "\"buffer_size\": 40, \"ring_bytes\": 640, \"buffer_page\": 0,"
            "\"buffer_offset\": 8, \"buffer_len\": 12, \"buffer_ops\": 16,"
            "\"buffer_flags\": 24, \"buffer_private\": 32,"
            "\"struct_page_size\": 64, \"page_offset_base\": \"0xffffff8000000000\","
            "\"vmemmap_start\": \"0xfffffffe00000000\", \"layout_source\": \"btf\" }");
        replace_all(&kdp,
            "    \"trace\": { \"gfp\": { \"offset\": 24, \"size\": 8 } }",
            "    \"trace\": { \"gfp\": { \"offset\": 24, \"size\": 8 } },"
            "    \"scratch\": \"0x24ee000\","
            "    \"umh\": {"
            "\"text_base_delta\": -2013265920, \"exec_work\": \"0xd3950\", \"work_func\": 24,"
            "\"subprocess_info\": { \"work\": 0, \"complete\": 48, \"path\": 56, \"argv\": 64,"
            "\"envp\": 72, \"wait\": 80, \"init\": 88, \"cleanup\": 96, \"data\": 104 },"
            "\"completion\": { \"done\": 0, \"wait\": 8, \"task_list\": 16 },"
            "\"slide\": null, \"carrier\": null, \"delivery\": null,"
            "\"host\": { \"binder\": { \"symbol\": 36908480, \"restorable\": false,"
            "\"original\": { \"func\": 13970200, \"envp\": 0, \"wait\": 0, \"init\": 0 } },"
            "\"key_gc\": { \"symbol\": 37680760, \"restorable\": true,"
            "\"original\": { \"func\": 7083244, \"complete\": 24038833, \"path\": 0,"
            "\"argv\": 0, \"envp\": 0, \"wait\": 0, \"init\": 0, \"cleanup\": 0 } } } }");
        struct timer_profile kp;
        {
            char kerr[256] = {};
            if (timer_profile_parse(kdp.data(), kdp.size(), &kp, kerr,
                                    sizeof(kerr)) != 0) {
                std::fprintf(stderr, "the KDP-safe document did not decode: %s\n",
                             kerr);
                return 1;
            }
        }
        if (!kp.kdp || !kp.has_pipe || !kp.umh_present ||
            !kp.umh.host.restorable || kp.umh.host.symbol != 37680760ULL ||
            kp.umh.exec_work != 0xd3950ULL || kp.umh.sub_complete != 48 ||
            kp.scratch_image != 0x24ee000ULL ||
            kp.phys_load != 0x40000000ULL ||
            kp.pipe.anon_pipe_buf_ops != 0x1168c10ULL ||
            kp.pipe.bufs != 168 || !kp.umh.host.has[0] ||
            kp.umh.host.original[0] != 7083244ULL) {
            std::fputs("KDP-safe facts wrong\n", stderr);
            return 1;
        }
        /* Legacy binder-only profile: key_gc is never replaced by binder, so
         * the KDP document fails at parse time (before any exploit work). */
        std::string binder_only(kdp);
        replace_all(&binder_only,
            "\"key_gc\": { \"symbol\": 37680760, \"restorable\": true,"
            "\"original\": { \"func\": 7083244, \"complete\": 24038833, \"path\": 0,"
            "\"argv\": 0, \"envp\": 0, \"wait\": 0, \"init\": 0, \"cleanup\": 0 } }",
            "\"key_gc\": null");
        char berr[256] = {};
        struct timer_profile kp_bo;
        if (timer_profile_parse(binder_only.data(), binder_only.size(), &kp_bo,
                                berr, sizeof(berr)) == 0 ||
            kp_bo.umh_present || kp_bo.umh.host.symbol == 36908480ULL) {
            std::fputs("binder-only KDP profile must be refused at parse time\n",
                       stderr);
            return 1;
        }
        /* Non-restorable key_gc: also refused at parse time. */
        std::string non_rest(kdp);
        replace_all(&non_rest, "\"symbol\": 37680760, \"restorable\": true",
                    "\"symbol\": 37680760, \"restorable\": false");
        struct timer_profile kp_nr;
        if (timer_profile_parse(non_rest.data(), non_rest.size(), &kp_nr,
                                berr, sizeof(berr)) == 0 || kp_nr.umh_present) {
            std::fputs("non-restorable key_gc must be refused at parse time\n",
                       stderr);
            return 1;
        }
        std::string no_pipe(kdp);
        replace_all(&no_pipe, "\"pipe\": {", "\"pipe_off\": {");
        struct timer_profile kp2;
        if (parse(no_pipe, &kp2) == 0) {
            std::fputs("a KDP document without pipe must be refused\n", stderr);
            return 1;
        }
        /* The KDP endgame facts belong to the timer block: a document whose
         * ghostlock block carries them instead must be refused. */
        std::string ghostlock_only(kDocument);
        replace_all(&ghostlock_only, "  \"kernel\": {",
            "  \"devices\": { \"gts10u\": { \"phys\": { \"load\": \"0x40000000\", \"offset\": \"0x40000000\" } } },\n  \"kernel\": {");
        replace_all(&ghostlock_only, "\"kdp\": false",
            "\"kdp\": true, \"pipe\": {"
            "\"anon_pipe_buf_ops\": \"0x1168c10\", \"info_size\": 184,"
            "\"info_alloc\": 192, \"bufs\": 168, \"head\": 96, \"tail\": 100,"
            "\"buffer_size\": 40, \"ring_bytes\": 640, \"buffer_page\": 0,"
            "\"buffer_offset\": 8, \"buffer_len\": 12, \"buffer_ops\": 16,"
            "\"buffer_flags\": 24, \"buffer_private\": 32,"
            "\"struct_page_size\": 64, \"page_offset_base\": \"0xffffff8000000000\","
            "\"vmemmap_start\": \"0xfffffffe00000000\", \"layout_source\": \"btf\" }");
        replace_all(&ghostlock_only, "\"ghostlock\": null",
            "\"ghostlock\": {"
            "\"anchor\": { \"image\": \"0x240b068\", \"bytes\": 4096, \"stride\": 32, \"scratch\": \"0x23b5000\" },"
            "\"umh\": {"
            "\"text_base_delta\": -2013265920, \"exec_work\": \"0xd3950\", \"work_func\": 24,"
            "\"subprocess_info\": { \"work\": 0, \"complete\": 48, \"path\": 56, \"argv\": 64,"
            "\"envp\": 72, \"wait\": 80, \"init\": 88, \"cleanup\": 96, \"data\": 104 },"
            "\"completion\": { \"done\": 0, \"wait\": 8, \"task_list\": 16 },"
            "\"slide\": null, \"carrier\": null, \"delivery\": null,"
            "\"host\": { \"binder\": { \"symbol\": 36908480, \"restorable\": false,"
            "\"original\": { \"func\": 13970200, \"envp\": 0, \"wait\": 0, \"init\": 0 } },"
            "\"key_gc\": null, \"netstamp\": null, \"bio_dirty\": null } } }");
        struct timer_profile kp3;
        if (parse(ghostlock_only, &kp3) == 0) {
            std::fputs("a KDP document with ghostlock.umh only must be refused\n",
                       stderr);
            return 1;
        }
    }
    return 0;
}
