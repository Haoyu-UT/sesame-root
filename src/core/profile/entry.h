#ifndef GHOSTLOCK_PROFILE_ENTRY_H
#define GHOSTLOCK_PROFILE_ENTRY_H

#include <cstddef>
#include <cstdint>

#include "profile/json_profile.h"
#include "profile/model.h"

namespace ghostlock::profile_entry {
    using component_ids = ghostlock::json_profile::component_ids;

    /* Reads a document from a file path. */
    int32_t read_profile_file(const char *path,
                              struct ghostlock::profile::kernel_offsets *out,
                              char *release_buf, size_t release_buf_cap,
                              component_ids *ids = nullptr);
} // namespace ghostlock::profile_entry

#endif
