package com.sesame.app.data

import com.sesame.app.domain.model.HandoffKind
import com.sesame.app.domain.model.HandoffResolution
import com.sesame.app.domain.model.HandoffState
import com.sesame.app.domain.model.HandoffVerdict
import com.sesame.app.domain.model.RootManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The presentation projections (picker rows and family lines) over a
 * resolution. The rule set itself is pinned by the extractor's tests
 * (tools/extract_rs/src/handoff.rs); the Kotlin front end's report mapping is
 * covered by ManagerScannerScanTest.
 */
class HandoffResolverTest {
    private fun ksu(
        pkg: String,
        suitable: Boolean = true,
        kmis: List<String> = listOf("android12-5.10"),
    ) = RootManager.Ksu(
        packageName = pkg,
        label = pkg,
        ksudPath = "/x/$pkg/libksud.so",
        kmis = kmis,
        suitable = suitable,
    )

    private fun magisk(pkg: String, missing: Set<String> = emptySet()) =
        RootManager.Magisk(
            packageName = pkg,
            label = pkg,
            nativeLibDir = "/x/$pkg/lib",
            apkPath = "/x/$pkg/base.apk",
            missing = missing,
        )

    private fun feasible(manager: RootManager, reason: String, kmi: String? = null) =
        HandoffVerdict(
            manager,
            HandoffState.FEASIBLE,
            reason,
            kmi ?: if (manager.kind == HandoffKind.KSU) "android12-5.10" else null,
        )

    private fun infeasible(manager: RootManager, reason: String) =
        HandoffVerdict(manager, HandoffState.INFEASIBLE, reason, null)

    private fun resolution(
        verdicts: List<HandoffVerdict>,
        order: List<HandoffVerdict> = verdicts.filter { it.state == HandoffState.FEASIBLE },
    ) = HandoffResolution(verdicts, order)

    @Test
    fun `the picker lists an installed but unsuitable manager`() {
        val plan = resolution(
            listOf(infeasible(ksu("a", suitable = false), "not suitable")),
        )
        val rows = HandoffResolver.choices(plan)
        assertEquals(1, rows.size)
        assertFalse(rows.single().feasible)
        assertEquals(HandoffKind.KSU, rows.single().kind)
        assertEquals("not suitable", rows.single().verdict)
    }

    @Test
    fun `picker rows carry feasibility and evidence across both families`() {
        val plan = resolution(
            listOf(
                feasible(ksu("a"), "provides android12-5.10"),
                infeasible(ksu("gone", suitable = false), "not suitable"),
                infeasible(
                    magisk("com.topjohnwu.magisk", setOf("magiskpolicy")),
                    "native libs incomplete (missing magiskpolicy)",
                ),
            ),
        )
        val rows = HandoffResolver.choices(plan)
        assertEquals(
            listOf("a", "gone", "com.topjohnwu.magisk"),
            rows.map { it.packageName },
        )
        assertEquals(HandoffKind.KSU, rows[0].kind)
        assertTrue(rows[0].feasible)
        assertEquals("provides android12-5.10", rows[0].verdict)
        /* Installed but unusable stays a row (2026-11-28): "not found" and
         * "found but no late-load" must not look the same. */
        assertEquals(HandoffKind.KSU, rows[1].kind)
        assertFalse(rows[1].feasible)
        assertEquals("not suitable", rows[1].verdict)
        assertEquals(HandoffKind.MAGISK, rows[2].kind)
        assertFalse(rows[2].feasible)
        assertEquals(
            "native libs incomplete (missing magiskpolicy)",
            rows[2].verdict,
        )
    }

    @Test
    fun `family lines name the stored choice and the absent families`() {
        val row = feasible(ksu("a"), "provides android12-5.10")
        val plan = resolution(listOf(row))
        assertEquals(
            listOf(
                "handoff=ksu state=feasible reason=selected:a",
                "handoff=magisk state=infeasible reason=not installed",
            ),
            HandoffResolver.familyLines(plan, "a"),
        )
    }

    @Test
    fun `a stored but infeasible choice is named in the family line`() {
        val plan = resolution(
            listOf(
                feasible(ksu("a"), "provides android12-5.10"),
                infeasible(
                    magisk("com.topjohnwu.magisk", setOf("magiskpolicy")),
                    "native libs incomplete (missing magiskpolicy)",
                ),
            ),
        )
        assertEquals(
            "handoff=magisk state=infeasible reason=selected:com.topjohnwu.magisk " +
                "infeasible — using a; native libs incomplete (missing magiskpolicy)",
            HandoffResolver.familyLines(plan, "com.topjohnwu.magisk")
                .first { it.startsWith("handoff=magisk") },
        )
        assertEquals(
            "handoff=ksu state=feasible reason=available (1 candidate)",
            HandoffResolver.familyLines(plan, "com.topjohnwu.magisk")
                .first { it.startsWith("handoff=ksu") },
        )
    }

    @Test
    fun `an empty plan reports both families`() {
        val plan = HandoffResolution(emptyList(), emptyList())
        assertTrue(plan.isEmpty)
        assertEquals(
            listOf(
                "handoff=ksu state=infeasible reason=no ksud with late-load support",
                "handoff=magisk state=infeasible reason=not installed",
            ),
            HandoffResolver.familyLines(plan, null),
        )
    }

    @Test
    fun `the family line counts the feasible candidates and respects the order`() {
        val a = feasible(ksu("a"), "provides android12-5.10")
        val b = feasible(ksu("b"), "provides android12-5.10")
        val plan = resolution(listOf(a, b), listOf(b, a))
        assertEquals(
            listOf("b", "a"),
            plan.feasible.map { it.manager.packageName },
        )
        assertEquals(
            "handoff=ksu state=feasible reason=selected:b",
            HandoffResolver.familyLines(plan, "b").first(),
        )
        assertEquals(
            "handoff=ksu state=feasible reason=available (2 candidates)",
            HandoffResolver.familyLines(plan, null).first(),
        )
    }
}
