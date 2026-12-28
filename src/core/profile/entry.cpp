/* Profile entry point: the prebuilt-profile file (the run document under
 * `--run`, or the standalone `--load-prebuilt-profile` bench path). The mapper
 * in profile/json_profile.cpp turns the canonical JSON document into the
 * transport struct. */
#include "profile/entry.h"

#include "support/native_resource.hpp"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

#include <string>
#include <string_view>

namespace ghostlock::profile_entry {
    namespace {
        constexpr size_t kMaxDocument = 1U << 20; /* 1 MiB */

        int32_t read_all(int32_t fd, std::string *out) {
            std::string buffer(kMaxDocument, '\0');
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
                return -1;
            }
            if (used == 0 || used == buffer.size()) {
                errno = used == buffer.size() ? EFBIG : EINVAL;
                return -1;
            }
            buffer.resize(used);
            *out = std::move(buffer);
            return 0;
        }

        int32_t decode(const std::string &document, profile::kernel_offsets *out,
                       char *release_buf, size_t release_buf_cap,
                       component_ids *ids) {
            char err[256] = {};

            if (ghostlock::json_profile::parse(
                    std::string_view(document.data(), document.size()), out,
                    release_buf, release_buf_cap, ids, err, sizeof(err)) != 0) {
                /* One message, and the caller's own "cannot load" line follows;
                 * a refusal must be diagnosable from the run log alone. */
                std::fprintf(stderr, "%s\n",
                             err[0] ? err : "profile: cannot decode the document");
                return -1;
            }
            return 0;
        }
    } // namespace

    int32_t read_profile_file(const char *path, profile::kernel_offsets *out,
                              char *release_buf, size_t release_buf_cap,
                              component_ids *ids) {
        if (!path || !out || !release_buf || release_buf_cap == 0) {
            errno = EINVAL;
            return -1;
        }
        ghostlock::support::UniqueFd fd(open(path, O_RDONLY | O_CLOEXEC));
        if (!fd.valid()) return -1;
        std::string document;
        const int32_t rc = read_all(fd.get(), &document);
        if (rc != 0) return -1;
        return decode(document, out, release_buf, release_buf_cap, ids);
    }
} // namespace ghostlock::profile_entry
