/*
 * GhostLock — middleware route entry (Batch 4, D1=B slice 3b).
 *
 * Single route write, moved out of the retired procedure; behavior is
 * unchanged (the route policy and race still run inside run_main_route_threads).
 */

#include "route/route_middleware.hpp"

#include "common.h"

#include "race/threads.hpp"
#include "route/compat_carrier.h"

namespace ghostlock::route::middleware {
    Status run_middleware_route(session::ExploitSession &session,
                                const memory::WriteRequest &request) {
        /* Consumption-site fail-close (2026-12-12): every route stamps the
         * fake waiter from the profile's per-image waiter facts. A missing
         * fact is not a fallback -- the code used to default to the node
         * layout and the walk then read waiter->lock from the wrong stack
         * word (rt_mutex_adjust_prio_chain+0x188, measured). Refuse before
         * any race thread starts. */
        const profile::TargetProfile &target = session.profile;
        if (!target.waiter_layout_stated()) {
            pr_error("[route] refused: the profile does not state the waiter "
                     "layout (kernel.struct.waiter.shape); a route stamp would "
                     "be a guess\n");
            return false;
        }
        if (target.has_compact_waiter() && target.release_has_wake_state() &&
            !target.waiter_wake_state_stated()) {
            pr_error("[route] refused: the release packs wake_state into the "
                     "waiter prio word but the profile does not state its "
                     "offset; a route stamp would use the wrong word\n");
            return false;
        }
#if defined(__ANDROID__)
        /* A profile that asks for the AArch32 carrier runs the same dance in
         * the armv7 helper: the kernel write and every kernel address stay on
         * this side of the boundary. See compat_carrier.h. */
        if (compat::carrier_requested()) {
            return compat::run_compat_carrier(request);
        }
#endif
        return race::run_main_route_threads(request);
    }
} // namespace ghostlock::route::middleware
