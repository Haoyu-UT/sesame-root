/* Host test for the exploit-time UMH carrier-node selection helpers. */
#include "session/carrier_nodes.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace ghostlock::session::carrier_nodes;

namespace {
    int checks = 0;
    int failures = 0;

    void check(bool condition, const char *what) {
        checks++;
        if (!condition) {
            failures++;
            std::fprintf(stderr, "FAIL: %s\n", what);
        }
    }
}

int main() {
    check(is_hidden_name("ashmem"), "ashmem is hidden");
    check(is_hidden_name("metis"), "metis is hidden");
    check(is_hidden_name("ssc_screenshot_info"), "ssc_screenshot_info is hidden");
    check(!is_hidden_name("uinput"), "uinput is not hidden by name");
    check(!is_hidden_name(nullptr), "null name is not hidden");

    std::vector<Candidate> collected;
    collect("/nonexistent-carrier-dir", &collected);
    check(collected.empty(), "missing root collects nothing");

    uint32_t minor = 0;
    check(!node_minor("/nonexistent-carrier-node", &minor),
          "missing node has no minor");

    uint32_t first_minor = 0;
    uint32_t second_minor = 0;
    const char *bad = nullptr;
    int err = 0;
    check(validate_pair("relative", "/dev/null", &first_minor, &second_minor,
                        &bad, &err) == PairError::NotAbsolute,
          "relative path is refused");
    check(validate_pair("/nonexistent-a", "/nonexistent-b", &first_minor,
                        &second_minor, &bad, &err) == PairError::NotMajor10,
          "missing node is not major 10");

    check(is_hidden_choice("/dev/ashmem", 127), "ashmem is a hidden choice");
    check(!is_hidden_choice("/dev/uhid", 239), "uhid is not hidden by name");

    Selection selection;
    check(!select_runtime("/nonexistent-carrier-dir", &selection),
          "empty root selects nothing");
    check(selection.candidates == 0 && selection.usable == 0 &&
                  selection.tried == 0,
          "empty root counts are zero");
    if (failures != 0) {
        std::fprintf(stderr, "carrier_nodes_test: %d checks, %d failed\n",
                     checks, failures);
        return 1;
    }
    std::printf("carrier_nodes_test: %d checks, 0 failed\n", checks);
    return 0;
}
