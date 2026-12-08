package com.sesame.app.shizuku

/**
 * The GhostLock native's terminal exit codes beyond the generic 0 (completed)
 * and 1 (failed).
 *
 * A carrier layout loss is its own code: the route was never placed, nothing
 * was planted, and — unlike the timer route — there is no one-attempt-per-boot
 * contract, so the UI offers a same-boot retry instead of a reboot.
 *
 * See docs/analysis/carrier-cpu-placement-spec.md.
 */
internal object RunVerdict {
    /** Fewer than two stable CPUs at setup, or the driver CPU refused:
     * nothing was placed or planted. */
    const val LayoutLost = 5

    fun isLayoutLost(code: Int): Boolean = code == LayoutLost
}
