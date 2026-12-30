/* Unit tests for the shared JSON -> umh_core_facts mapper (umh_profile.c). */

#include "support/umh_profile.h"
#include "support/umh_core.h"
#include "profile/json.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>

namespace {
    const char kValidUm[] =
        "{"
        "\"exec_work\": \"0xd4554\", \"work_func\": 24,"
        "\"subprocess_info\": {\"complete\":48,\"path\":56,\"argv\":64,"
        "\"envp\":72,\"wait\":80,\"init\":88,\"cleanup\":96},"
        "\"completion\": {\"done\":0,\"wait\":8,\"task_list\":16},"
        "\"host\": {"
        "  \"binder\": {\"symbol\":\"bad-number\",\"restorable\":false},"
        "  \"key_gc\": {\"symbol\":37680760,\"restorable\":true,"
        "    \"original\": {\"func\":7083244,\"complete\":24038833,\"path\":0,"
        "\"argv\":0,\"envp\":0,\"wait\":0,\"init\":0,\"cleanup\":0}}"
        "}}";

    int map_text(const std::string &text, umh_core_facts *out,
                 const char **bad) {
        gl_json_document doc{};
        char err[128] = {};
        assert(gl_json_parse(text.data(), text.size(), &doc, err,
                             sizeof err) == 0);
        int rc = umh_profile_map(&doc.root, out, bad);
        gl_json_free(&doc);
        return rc;
    }

    std::string replace_once(std::string s, const char *from,
                             const char *to) {
        size_t pos = s.find(from);
        assert(pos != std::string::npos);
        s.replace(pos, std::strlen(from), to);
        return s;
    }
} // namespace

int main() {
    /* 1. Valid key_gc with an unparseable binder sibling: binder ignored. */
    {
        umh_core_facts f{};
        const char *bad = nullptr;
        assert(map_text(kValidUm, &f, &bad) == 0);
        assert(f.exec_work == 0xd4554 && f.work_func == 24);
        assert(f.sub_complete == 48 && f.sub_cleanup == 96);
        assert(f.comp_task_list == 16);
        assert(f.host.symbol == 37680760ULL && f.host.restorable == 1);
        assert(umh_core_host_restorable(&f) == 1);
        assert(f.host.has[UMH_FIELD_FUNC] == 1 &&
               f.host.original[UMH_FIELD_FUNC] == 7083244ULL);
    }

    /* 2. Binder-only host map: refused with -2, never copies binder symbol. */
    {
        std::string binder_only =
            "{\"exec_work\":\"0xd4554\",\"work_func\":24,"
            "\"subprocess_info\":{\"complete\":48,\"path\":56,\"argv\":64,"
            "\"envp\":72,\"wait\":80,\"init\":88,\"cleanup\":96},"
            "\"completion\":{\"task_list\":16},"
            "\"host\":{\"binder\":{\"symbol\":36908480,\"restorable\":false,"
            "\"original\":{\"func\":13970200}}}}";
        umh_core_facts f{};
        const char *bad = nullptr;
        assert(map_text(binder_only, &f, &bad) == -2);
        assert(f.host.symbol == 0 && !umh_core_host_restorable(&f));
    }

    /* 3. Non-restorable key_gc -> -2. */
    {
        std::string text = replace_once(kValidUm,
            "\"symbol\":37680760,\"restorable\":true",
            "\"symbol\":37680760,\"restorable\":false");
        umh_core_facts f{};
        assert(map_text(text, &f, nullptr) == -2);
        assert(f.host.restorable == 0);
    }

    /* 4. Wrong restorable type -> -1 with bad_field naming restorable. */
    {
        std::string text = replace_once(kValidUm, "\"restorable\":true",
                                        "\"restorable\":\"yes\"");
        umh_core_facts f{};
        const char *bad = nullptr;
        assert(map_text(text, &f, &bad) == -1);
        assert(bad && std::strcmp(bad, "host.key_gc.restorable") == 0);
    }

    /* 5. Missing exec_work -> -2 (incomplete core layout). */
    {
        std::string text = replace_once(kValidUm,
            "\"exec_work\": \"0xd4554\",", "");
        umh_core_facts f{};
        assert(map_text(text, &f, nullptr) == -2);
    }

    /* 6. Bad exec_work string -> -1. */
    {
        std::string text = replace_once(kValidUm, "\"exec_work\": \"0xd4554\"",
                                        "\"exec_work\": \"xyz\"");
        umh_core_facts f{};
        const char *bad = nullptr;
        assert(map_text(text, &f, &bad) == -1);
        assert(bad && std::strcmp(bad, "exec_work") == 0);
    }

    std::puts("umh_profile_test: ok");
    return 0;
}
