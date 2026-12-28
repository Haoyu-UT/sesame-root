package com.sesame.app.shizuku

import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UserServiceConnectPolicyTest {
    @Test
    fun timeoutCoversColdUserServiceInit() {
        /* A 3 s window kills a dexopting UserService on every retry. */
        assertTrue(UserServiceConnectPolicy.TIMEOUT_MS >= 10_000L)
    }

    @Test
    fun retryBudgetIsBoundedAndPaced() {
        assertTrue(UserServiceConnectPolicy.RETRY_DELAY_MS >= 200L)
        assertTrue(UserServiceConnectPolicy.MAX_ATTEMPTS >= 2)
        val worstCaseMs = UserServiceConnectPolicy.MAX_ATTEMPTS *
            UserServiceConnectPolicy.TIMEOUT_MS +
            (UserServiceConnectPolicy.MAX_ATTEMPTS - 1) *
            UserServiceConnectPolicy.RETRY_DELAY_MS
        assertTrue(worstCaseMs <= 45_000L)
    }

    @Test
    fun shizukuUnavailableIsDisjointFromToolVerdictCodes() {
        assertTrue(TimerVerdict.ShizukuUnavailable < 0)
        assertNotEquals(TimerVerdict.NotStarted, TimerVerdict.ShizukuUnavailable)
    }
}
