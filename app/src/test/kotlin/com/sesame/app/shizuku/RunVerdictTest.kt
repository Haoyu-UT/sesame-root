package com.sesame.app.shizuku

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The carrier's layout verdict is its own exit code, distinct from the timer's
 * one-attempt code: the carrier plants nothing and may be retried in the same
 * boot, so the UI must not show the timer's reboot notice.
 */
class RunVerdictTest {
    @Test
    fun layoutLossIsItsOwnCode() {
        assertTrue(RunVerdict.isLayoutLost(RunVerdict.LayoutLost))
        assertFalse(RunVerdict.isLayoutLost(0))
        assertFalse(RunVerdict.isLayoutLost(1))
        assertFalse(RunVerdict.isLayoutLost(TimerVerdict.LayoutLost))
    }

    @Test
    fun aTransientPinFailureIsNotALayoutLoss() {
        /* Step 34 (a refused pin) is reported in the log, not the exit code;
         * the run keeps its generic failure if every attempt refuses. */
        assertFalse(RunVerdict.isLayoutLost(34))
    }
}
