#ifndef GHOSTLOCK_SESSION_CARRIER_NODES_H
#define GHOSTLOCK_SESSION_CARRIER_NODES_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ghostlock::session::carrier_nodes {
    /* The UMH carrier needs two app-openable major-10 misc nodes with
     * distinct minors. The pair is a runtime fact: it is selected at exploit
     * time (post-W1, while SELinux is permissive), not stored in a profile.
     * The optional devices.<id>.umh_carrier_nodes override or the lab env can
     * supply paths first; otherwise select_runtime() enumerates /dev. */

    struct Candidate final {
        std::string path;
        uint32_t minor;
        bool hidden;
    };

    struct Selection final {
        std::string first;
        std::string second;
        uint32_t first_minor = 0;
        uint32_t second_minor = 0;
        std::size_t candidates = 0;
        std::size_t usable = 0;
        int32_t tried = 0;
    };

    enum class PairError {
        None,
        NotAbsolute,
        NotMajor10,
        NotOpenable,
        SameMinor,
    };

    [[nodiscard]] bool is_hidden_name(const char *name);

    /* Enumerate char devices of major 10 under root (one level of
     * subdirectories; capped at 256 candidates). */
    void collect(const char *root, std::vector<Candidate> *out);

    [[nodiscard]] bool node_minor(const char *path, uint32_t *minor_out);

    /* Stat + open(O_RDWR|O_NONBLOCK|O_CLOEXEC) + one short read probe. */
    [[nodiscard]] bool probe_node(const char *path, uint32_t *minor_out);

    /* Validate an explicit pair (lab env or profile override). */
    [[nodiscard]] PairError validate_pair(const char *first, const char *second,
                                          uint32_t *first_minor,
                                          uint32_t *second_minor,
                                          const char **bad_path,
                                          int *error_number);

    /* True when an explicit app choice is a known-hot name or shares its minor
     * with one (defense in depth; the app UI already hides them). */
    [[nodiscard]] bool is_hidden_choice(const char *path, uint32_t minor);

    /* Exploit-time selection from root (normally "/dev"): hide known-hot names
     * and every node sharing their minor, skip nodes the engine's DAC cannot
     * open, sort by path, and probe until two distinct-minor nodes open. */
    [[nodiscard]] bool select_runtime(const char *root, Selection *out);
}

#endif
