package com.sesame.app.domain.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The physical layout is a route prerequisite, and the one rule below is shared
 * by generation and import verification. The native's `init_for_soc` is the
 * authority: only an explicitly detected Qualcomm may leave a half null and
 * receive the compiled default; every other platform must state both halves.
 */
class PhysicalLayoutTest {
    private val mediatek = "MediaTek MT6897"
    private val qualcomm = "QTI SM8475"
    private val qualcommNames = listOf(
        qualcomm,
        "Qualcomm SM8650",
        "SM8475",
        "Snapdragon 8 Gen 3",
    )
    private val requiredBoth = listOf(
        mediatek,
        "Google Tensor G4",
        "Google GS201",
        "Xring O1",
        "Unisoc T606",
        "Exynos 2400",
        "",
    )
    private val everySoc = qualcommNames + requiredBoth

    @Test
    fun `qualcomm resolves both halves from a compiled default`() {
        for (soc in qualcommNames) {
            assertEquals(soc, PhysSource.Defaulted, physRule(soc).load)
            assertEquals(soc, PhysSource.Defaulted, physRule(soc).offset)
            assertTrue(soc, generationPhysComplete(soc, loadPresent = false, offsetPresent = false))
            assertTrue(soc, physPairErrors(soc, loadPresent = false, offsetPresent = false).isEmpty())
        }
    }

    @Test
    fun `every non-qualcomm platform requires both halves`() {
        for (soc in requiredBoth) {
            assertEquals(soc, PhysSource.Required, physRule(soc).load)
            assertEquals(soc, PhysSource.Required, physRule(soc).offset)
            assertTrue(soc, generationPhysComplete(soc, loadPresent = true, offsetPresent = true))
            assertFalse(soc, generationPhysComplete(soc, loadPresent = true, offsetPresent = false))
            assertFalse(soc, generationPhysComplete(soc, loadPresent = false, offsetPresent = true))
            assertFalse(soc, generationPhysComplete(soc, loadPresent = false, offsetPresent = false))
            assertEquals(soc, 2, physPairErrors(soc, false, false).size)
            assertEquals(soc, 1, physPairErrors(soc, loadPresent = true, offsetPresent = false).size)
            assertEquals(soc, 1, physPairErrors(soc, loadPresent = false, offsetPresent = true).size)
            assertTrue(soc, physPairErrors(soc, loadPresent = true, offsetPresent = true).isEmpty())
        }
    }

    @Test
    fun `generation and import verification reach the same verdict`() {
        for (soc in everySoc) {
            for (needsW1 in listOf(true, false)) {
                for (load in listOf(true, false)) {
                    for (offset in listOf(true, false)) {
                        assertEquals(
                            "$soc needsW1=$needsW1 load=$load offset=$offset",
                            generationPhysComplete(soc, load, offset, needsW1),
                            physPairErrors(soc, load, offset, needsW1).isEmpty(),
                        )
                    }
                }
            }
        }
    }

    @Test
    fun `soc family mirrors the native classifier`() {
        assertEquals("qcom", socFamilyOf("QTI SM8475", "taro"))
        assertEquals("qcom", socFamilyOf("Qualcomm SM8650"))
        assertEquals("mtk", socFamilyOf("Mediatek MT6897", "mt6897"))
        assertEquals("google", socFamilyOf("Google Tensor G4"))
        assertEquals("xring", socFamilyOf("Xring O1"))
        assertEquals("unknown", socFamilyOf("Unisoc T606", "ums9230"))
        assertEquals("unknown", socFamilyOf(""))
    }

    @Test
    fun `a timer-only profile never needs the pair`() {
        for (soc in everySoc) {
            assertTrue(soc, generationPhysComplete(soc, false, false, needsW1 = false))
            assertTrue(soc, physPairErrors(soc, false, false, needsW1 = false).isEmpty())
        }
    }
}
