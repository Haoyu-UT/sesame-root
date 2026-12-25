package com.sesame.app.domain.model

import com.sesame.app.data.profile.ProfileResolver
import com.sesame.app.data.valueMapOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The pre-flight's optional `kernel.symbols.kptr_restrict` gate: only an
 * armed/loaded vivo hooks_defend window together with kptr_restrict >= 2 (or
 * an unreadable kptr value) refuses a guard-neutralising route profile that
 * predates the symbol.
 */
class KptrRestrictPreflightTest {
    private fun document(symbols: Map<String, Any?>): Map<String, Any?> =
        valueMapOf("kernel" to valueMapOf("symbols" to symbols))

    @Test
    fun onlyGuardNeutralisingRoutesWithoutTheSymbolAreAffected() {
        assertNull(kptrRestrictPreflightFailure(false, false, GuardRuntimeProbe(true, 2)))
        assertNull(kptrRestrictPreflightFailure(true, true, GuardRuntimeProbe(true, 2)))
        assertNull(kptrRestrictPreflightFailure(true, false, GuardRuntimeProbe(false, 2)))
        assertNull(kptrRestrictPreflightFailure(true, false, GuardRuntimeProbe(null, 2)))
        assertNull(kptrRestrictPreflightFailure(true, false, GuardRuntimeProbe(true, 0)))
        assertNull(kptrRestrictPreflightFailure(true, false, GuardRuntimeProbe(true, 1)))
    }

    @Test
    fun aGuardPresentProfileWithoutTheSymbolIsRefusedAtKptrTwoOrUnreadable() {
        assertEquals(
            PreflightFailure.KPTR_RESTRICT_SYMBOL_MISSING,
            kptrRestrictPreflightFailure(true, false, GuardRuntimeProbe(true, 2)),
        )
        assertEquals(
            PreflightFailure.KPTR_RESTRICT_SYMBOL_MISSING,
            kptrRestrictPreflightFailure(true, false, GuardRuntimeProbe(true, null)),
        )
    }

    @Test
    fun theGuardProbeIsParsedConservatively() {
        assertEquals(
            GuardRuntimeProbe(true, 2),
            parseGuardRuntimeProbe("guard=present kptr_restrict=2"),
        )
        assertEquals(
            GuardRuntimeProbe(false, 0),
            parseGuardRuntimeProbe("guard=absent kptr_restrict=0"),
        )
        assertEquals(
            GuardRuntimeProbe(null, null),
            parseGuardRuntimeProbe("guard=unknown kptr_restrict=unreadable"),
        )
    }

    @Test
    fun theResolvedDocumentRecognizesTheOptionalSymbol() {
        assertFalse(ProfileResolver.hasKptrRestrictSymbol(valueMapOf("kernel" to valueMapOf())))
        assertFalse(ProfileResolver.hasKptrRestrictSymbol(document(emptyMap())))
        assertFalse(ProfileResolver.hasKptrRestrictSymbol(document(mapOf("kptr_restrict" to null))))
        assertFalse(ProfileResolver.hasKptrRestrictSymbol(document(mapOf("kptr_restrict" to "0"))))
        assertTrue(ProfileResolver.hasKptrRestrictSymbol(document(mapOf("kptr_restrict" to "0x213baf8"))))
        assertTrue(ProfileResolver.hasKptrRestrictSymbol(document(mapOf("kptr_restrict" to 0x213baf8L))))
    }
}
