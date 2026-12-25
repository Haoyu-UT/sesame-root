#ifndef GHOSTLOCK_VICTIM_CONTEXT_HPP
#define GHOSTLOCK_VICTIM_CONTEXT_HPP

#include "support/native_resource.hpp"
#include "session/victim_spin.h"

#include <sys/types.h>

#include <utility>

namespace ghostlock::session::victim {
    /* Owns the six pipe ends of the victim protocol plus the child pid for one
 * W2/W3 chain. The child-side ends are closed by the fork child before
 * child_main runs; the parent-side ends are closed once their protocol step
 * is done. parked_cmd_w receives the cmd write end by move when a rooted child
 * is parked across W3 rounds.
 *
 * Scope exit never signals the child: a rooted victim that reads EOF finishes
 * the root handoff on its own, so retirement is always explicit
 * (retire_child()) and handoff transfers the pid away (release_child()). */
    class VictimContext final {
    public:
        VictimContext() noexcept = default;

        ~VictimContext() noexcept;

        VictimContext(const VictimContext &) = delete;

        VictimContext &operator=(const VictimContext &) = delete;

        /* The victim spin page, shared with the child across fork(). Owned
         * here; reallocated per spawn and unmapped on reset/destruction. */
        SpinPage *spin = nullptr;
        void release_spin_page() noexcept;

        ghostlock::support::UniqueFd task_read;
        ghostlock::support::UniqueFd cmd_write;
        ghostlock::support::UniqueFd uid_read;
        ghostlock::support::UniqueFd task_write;
        ghostlock::support::UniqueFd cmd_read;
        ghostlock::support::UniqueFd uid_write;
        /* Root-shell debug arm (GHOSTLOCK_ROOT_SHELL=1): the parent keeps the
         * pty master and relays it to the caller's terminal; the victim child
         * inherits the slave and hands it to the root worker as its
         * controlling terminal. Both stay empty in normal runs. */
        ghostlock::support::UniqueFd pty_master;
        ghostlock::support::UniqueFd pty_slave;

        [[nodiscard]] pid_t child() const noexcept { return child_; }
        void set_child(pid_t child) noexcept { child_ = child; }
        /* waitpid() reaped the child; drop the pid without signalling it. */
        void mark_child_exited() noexcept { child_ = -1; }
        /* Transfer the pid to a handoff/parked owner. */
        [[nodiscard]] pid_t release_child() noexcept {
            return std::exchange(child_, -1);
        }

        /* Explicit SIGKILL + reap for a child this context still owns. */
        void retire_child() noexcept;

    private:
        pid_t child_ = -1;
    };
} // namespace ghostlock::session::victim

#endif
