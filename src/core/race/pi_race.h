#ifndef PI_RACE_H
#define PI_RACE_H

#include "memory/payload_builder.h"
#include "route/route_status.h"
#include "support/native_resource.hpp"

#include <pthread.h>
#include <atomic>
#include <cstdint>

namespace ghostlock::race {
    /* Owns one PI race attempt: the two PI futexes the waiter walks, the three
     * worker threads and the route outcome. The atomics stay public because the
     * route operations read and write them from their hot loops; this class owns
     * the lifecycle that used to be spread across main.cpp helpers: creation
     * order (consumer -> owner -> waiter), the stop signal and the join order
     * (waiter -> owner -> consumer). */
    class PiRace final {
    public:
        PiRace() noexcept = default;

        PiRace(const PiRace &) = delete;

        PiRace &operator=(const PiRace &) = delete;

        ~PiRace() noexcept = default;

        /* All state returns to its reset value. The fast_repair latch is owned by
         * the caller (reset_main_route_state preserves it across resets). */
        [[nodiscard]] bool reset(uint32_t initial_delay_usec, int32_t main_cpu,
                                 int32_t consumer_cpu, int32_t driver_cpu = -1) noexcept;

        /* consumer -> owner -> waiter, matching the original creation order. On a
         * partial failure every already-started worker is asked to stop and joined
         * before the pthread_create error is returned. */
        [[nodiscard]] int32_t start_threads(void *(*waiter_entry)(void *),
                                        void *(*owner_entry)(void *),
                                        void *(*consumer_entry)(void *),
                                        const ghostlock::memory::WriteRequest *route_request) noexcept;

        /* Waits for the route to finish and returns its outcome. A route that
         * reports Ok without a consumer call and success has not won the race, so
         * the returned outcome degrades to Retryable, matching the bool the
         * previous free function returned. The wait itself is unbounded today:
         * see TODO(pi-timeout-01). */
        [[nodiscard]] ghostlock::route::RouteStatus run() noexcept;

        /* Business stop signal for the three workers; idempotent. */
        void request_stop() noexcept;

        /* waiter -> owner -> consumer join order; idempotent. */
        [[nodiscard]] int32_t join() noexcept;

        /* How long a route gives the consumer's call to come back before it
         * treats the walk as wedged: generous against the 30 ms stamp window.
         * On timeout the route stops retrying; the lifecycle's 2 s disarm
         * still runs afterwards. */
        static constexpr uint32_t kConsumerDrainMs = 1000;

        /* Close the handshake and wait for the consumer's call: elapsed ms, or
         * -1 on deadline. Userspace only; "inflight == 0" is then settled. */
        [[nodiscard]] int32_t wait_consumer_idle(uint32_t deadline_ms) noexcept;

        /* Testable counter merge used by run(): Ok with zero calls or zero
         * successes is not a routed attempt. */
        [[nodiscard]] static ghostlock::route::RouteStatus outcome_with_counters(
            const ghostlock::route::RouteStatus &outcome, int32_t calls, int32_t success) noexcept;

        /* C atomics cannot carry initializers in C++; static instances are
         * zero-initialized and every dynamic path calls reset() first.
         * Memory order: the hot-path stores/loads keep the original default
         * (sequentially consistent) semantics and reset() keeps the previous
         * relaxed stores. Do not relax either without a dedicated race gate. */
        uint32_t wait_futex = 0;
        uint32_t target_futex = 0;
        uint32_t chain_futex = 0;
        std::atomic<int32_t> waiter_ready;
        std::atomic<int32_t> waiter_waiting;
        std::atomic<int32_t> owner_started;
        std::atomic<int32_t> owner_chain_done;
        std::atomic<int32_t> owner_stop;
        std::atomic<int32_t> route_done;
        std::atomic<int32_t> waiter_tid;
        std::atomic<int32_t> consumer_go;
        std::atomic<int32_t> consumer_stop;
        std::atomic<int32_t> consumer_calls;
        std::atomic<int32_t> consumer_success;
        std::atomic<int32_t> consumer_inflight;
        /* Set by a worker whose verified CPU pin failed; the race then reports
         * ROUTE_RETRYABLE / step 34 instead of running the dance. */
        std::atomic<int32_t> cpu_error;
        /* The CPUs the workers actually pinned to: the profile pair normally,
         * another CPU after the shared fallback. -1 until that worker resolves.
         * The waiter publishes its CPU before it builds the chain; the consumer
         * excludes it, so the pair stays two distinct CPUs even when the
         * vendor's cpu_active set forced a move. */
        std::atomic<int32_t> waiter_cpu;
        std::atomic<int32_t> consumer_cpu_eff;
        std::atomic<uint32_t> route_delay_usec;
        std::atomic<int32_t> fast_repair;
        /* Parked walk (support::parked_walk_armed at start_threads): after the
         * route reports, the owner keeps the target futex and parks, the
         * waiter parks with its kernel stack alive, and run_main_route_threads
         * skips the teardown. The process must then be parked by its caller. */
        std::atomic<int32_t> park_after_route;

        int32_t main_cpu = 0;
        int32_t consumer_cpu = 0;
        /* The planned driver (the route main/owner CPU); -1 = no plan, so the
         * workers keep the legacy per-thread resolve path. */
        int32_t driver_cpu = -1;
        ghostlock::support::PthreadOwner waiter_owner;
        ghostlock::support::PthreadOwner owner_owner;
        ghostlock::support::PthreadOwner consumer_owner;
        const ghostlock::memory::WriteRequest *request = nullptr;
        ghostlock::route::RouteStatus route_status{};

    private:
        [[nodiscard]] int32_t abort_startup() noexcept;
    };
} // namespace ghostlock::race

#endif
