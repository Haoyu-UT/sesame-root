/* Host test for the status-record protocol helpers. The live stdin/stdout
 * channel is exercised on-device; here we lock the wire format and the ACK
 * matcher plus the enable/disable state machine. */
#include "support/run_state.hpp"

#include <cstdio>
#include <string>

namespace run_state = ghostlock::support::run_state;

int main() {
    const std::string marker(1, '\x1e');

    const std::string event = run_state::format_event("w3b", "in_progress");
    if (event != marker + "GLK_STATUS w3b in_progress\n") {
        std::fprintf(stderr, "bad event: %s", event.c_str());
        return 1;
    }

    if (!run_state::is_ack(marker + "GLK_STATUS_ACK")) return 1;
    if (run_state::is_ack("GLK_STATUS_ACK")) return 1;
    if (run_state::is_ack(marker + "GLK_STATUS w3b in_progress")) return 1;

    run_state::configure(false);
    if (run_state::enabled()) return 1;
    run_state::configure(true);
    if (!run_state::enabled()) return 1;
    run_state::configure(false);

    const std::string request = run_state::format_carrier_request("/dev/migt", "/dev/uhid");
    if (request != marker + "GLK_CARRIER_REQ /dev/migt /dev/uhid\n") {
        std::fprintf(stderr, "bad carrier request: %s", request.c_str());
        return 1;
    }
    const auto pick = run_state::parse_carrier_reply(
            marker + "GLK_CARRIER_PICK /dev/migt /dev/uhid");
    if (!pick.pick || pick.first != "/dev/migt" || pick.second != "/dev/uhid") {
        return 1;
    }
    const auto auto_reply = run_state::parse_carrier_reply(marker + "GLK_CARRIER_AUTO");
    if (auto_reply.pick) return 1;
    const auto bad = run_state::parse_carrier_reply(
            marker + "GLK_CARRIER_PICK relative /dev/uhid");
    if (bad.pick) return 1;
    const auto ack = run_state::parse_carrier_reply(marker + "GLK_STATUS_ACK");
    if (ack.pick) return 1;

    std::puts("run_state_test: ok");
    return 0;
}
