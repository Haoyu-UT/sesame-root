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

    /** The native's carrier-layout error line. The legacy/root-child path can
     *  exit generically (255) before the catalogued pipeline's exit-5 mapping
     *  is reached; this line is the authoritative "nothing was planted". */
    private const val CarrierLayoutError = "[!] carrier layout:"

    /** The native colors its prefixes ([!] is red); the raw native log keeps
     *  the escapes, so strip them before matching the verdict line. */
    private val AnsiEscape = Regex("\u001B\\[[0-9;]*m")

    fun isLayoutLost(code: Int): Boolean = code == LayoutLost

    fun isCarrierLayoutError(line: String): Boolean =
        line.replace(AnsiEscape, "").contains(CarrierLayoutError)

    /** A layout loss wins over a generic non-zero exit; a completed run (0) is
     *  never remapped. */
    fun effective(code: Int, layoutErrorSeen: Boolean): Int =
        if (code != 0 && layoutErrorSeen) LayoutLost else code
}
