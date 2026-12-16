#include "session/carrier_nodes.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace ghostlock::session::carrier_nodes {
    namespace {
        constexpr std::size_t kMaxCandidates = 256;
        constexpr int32_t kMaxTries = 32;
        constexpr int32_t kMaxDepth = 1;
    }

    bool is_hidden_name(const char *name) {
        static const char *const kHidden[] = {
                "ashmem", "metis", "ssc_screenshot_info"};
        if (name == nullptr) {
            return false;
        }
        for (const char *hidden : kHidden) {
            if (std::strcmp(name, hidden) == 0) {
                return true;
            }
        }
        return false;
    }

    namespace {
        void collect_at(const char *root, int32_t depth,
                        std::vector<Candidate> *out) {
            if (root == nullptr || out == nullptr) {
                return;
            }
            DIR *dir = opendir(root);
            if (dir == nullptr) {
                return;
            }
            struct dirent *entry = nullptr;
            while ((entry = readdir(dir)) != nullptr) {
                if (std::strcmp(entry->d_name, ".") == 0 ||
                    std::strcmp(entry->d_name, "..") == 0) {
                    continue;
                }
                const std::string path =
                        std::string(root) + "/" + entry->d_name;
                struct stat st {};
                if (stat(path.c_str(), &st) != 0) {
                    continue;
                }
                if (S_ISDIR(st.st_mode)) {
                    /* One level of subdirectories (e.g. the dma_heap nodes). */
                    if (depth < kMaxDepth) {
                        collect_at(path.c_str(), depth + 1, out);
                    }
                    continue;
                }
                if (!S_ISCHR(st.st_mode) || major(st.st_rdev) != 10) {
                    continue;
                }
                if (out->size() >= kMaxCandidates) {
                    continue;
                }
                Candidate candidate{};
                candidate.path = path;
                candidate.minor = static_cast<uint32_t>(minor(st.st_rdev));
                candidate.hidden = is_hidden_name(entry->d_name);
                out->push_back(std::move(candidate));
            }
            closedir(dir);
        }
    }

    void collect(const char *root, std::vector<Candidate> *out) {
        collect_at(root, 0, out);
    }

    bool node_minor(const char *path, uint32_t *minor_out) {
        struct stat st {};
        if (path == nullptr || minor_out == nullptr ||
            stat(path, &st) != 0 || !S_ISCHR(st.st_mode) ||
            major(st.st_rdev) != 10) {
            return false;
        }
        *minor_out = static_cast<uint32_t>(minor(st.st_rdev));
        return true;
    }

    bool probe_node(const char *path, uint32_t *minor_out) {
        uint32_t minor_value = 0;
        if (!node_minor(path, &minor_value)) {
            return false;
        }
        const int fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        char sink[8];
        (void) read(fd, sink, sizeof(sink));
        close(fd);
        if (minor_out != nullptr) {
            *minor_out = minor_value;
        }
        return true;
    }

    PairError validate_pair(const char *first, const char *second,
                            uint32_t *first_minor, uint32_t *second_minor,
                            const char **bad_path, int *error_number) {
        if (bad_path != nullptr) {
            *bad_path = nullptr;
        }
        if (error_number != nullptr) {
            *error_number = 0;
        }
        if (first == nullptr || second == nullptr || first[0] != '/' ||
            second[0] != '/') {
            return PairError::NotAbsolute;
        }
        uint32_t first_value = 0;
        for (int32_t i = 0; i < 2; i++) {
            const char *node = i == 0 ? first : second;
            uint32_t minor_value = 0;
            if (!node_minor(node, &minor_value)) {
                if (bad_path != nullptr) {
                    *bad_path = node;
                }
                return PairError::NotMajor10;
            }
            if (i == 1 && minor_value == first_value) {
                if (bad_path != nullptr) {
                    *bad_path = node;
                }
                if (first_minor != nullptr) {
                    *first_minor = first_value;
                }
                return PairError::SameMinor;
            }
            const int fd = open(node, O_RDWR | O_NONBLOCK | O_CLOEXEC);
            if (fd < 0) {
                if (bad_path != nullptr) {
                    *bad_path = node;
                }
                if (error_number != nullptr) {
                    *error_number = errno;
                }
                return PairError::NotOpenable;
            }
            char sink[8];
            (void) read(fd, sink, sizeof(sink));
            close(fd);
            if (i == 0) {
                first_value = minor_value;
                if (first_minor != nullptr) {
                    *first_minor = minor_value;
                }
            } else if (second_minor != nullptr) {
                *second_minor = minor_value;
            }
        }
        return PairError::None;
    }

    bool is_hidden_choice(const char *path, uint32_t minor) {
        if (path == nullptr) return true;
        const char *base = std::strrchr(path, '/');
        base = base == nullptr ? path : base + 1;
        if (is_hidden_name(base)) return true;
        std::vector<Candidate> all;
        collect("/dev", &all);
        for (const Candidate &candidate : all) {
            if (candidate.hidden && candidate.minor == minor) return true;
        }
        return false;
    }

    bool select_runtime(const char *root, Selection *out) {
        if (out == nullptr) {
            return false;
        }
        *out = Selection{};
        std::vector<Candidate> candidates;
        collect(root, &candidates);
        out->candidates = candidates.size();
        std::vector<uint32_t> hidden_minors;
        for (const Candidate &candidate : candidates) {
            if (!candidate.hidden) {
                continue;
            }
            if (std::find(hidden_minors.begin(), hidden_minors.end(),
                          candidate.minor) == hidden_minors.end()) {
                hidden_minors.push_back(candidate.minor);
            }
        }
        std::vector<Candidate> usable;
        for (const Candidate &candidate : candidates) {
            if (candidate.hidden) {
                continue;
            }
            if (std::find(hidden_minors.begin(), hidden_minors.end(),
                          candidate.minor) != hidden_minors.end()) {
                continue;
            }
            if (access(candidate.path.c_str(), R_OK | W_OK) != 0) {
                continue;
            }
            usable.push_back(candidate);
        }
        out->usable = usable.size();
        std::sort(usable.begin(), usable.end(),
                  [](const Candidate &a, const Candidate &b) {
                      return a.path < b.path;
                  });
        int32_t tried = 0;
        for (const Candidate &candidate : usable) {
            if (tried >= kMaxTries) {
                break;
            }
            if (candidate.path.size() >= 256) {
                continue;
            }
            tried++;
            uint32_t minor_value = 0;
            if (!probe_node(candidate.path.c_str(), &minor_value)) {
                continue;
            }
            if (out->first.empty()) {
                out->first = candidate.path;
                out->first_minor = minor_value;
                continue;
            }
            if (minor_value == out->first_minor) {
                continue;
            }
            out->second = candidate.path;
            out->second_minor = minor_value;
            out->tried = tried;
            return true;
        }
        out->tried = tried;
        return false;
    }
}
