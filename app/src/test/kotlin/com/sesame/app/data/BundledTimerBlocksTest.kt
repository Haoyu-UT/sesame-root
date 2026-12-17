package com.sesame.app.data

import android.app.Application
import com.sesame.app.data.profile.Timer98260
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Every bundled `timer` block must parse through the app's own timer
 * parser, and a block that carries the fake group must be a complete way-2
 * block.
 *
 * The timer tool re-checks its document at run time, but the bundle is the
 * app's input: a typo, an unquoted 64-bit address or a half-added fake group
 * must fail here, not on a phone. `ship_golden_profiles.py --check` owns the
 * store-to-bundle values; this test owns the bundle's own shape.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BundledTimerBlocksTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val loader = AssetConfigLoader(context)

    @Test
    fun `every bundled timer block parses and the way-2 groups are complete`() {
        val index = HoconSupport.parseValue(loader.load("kernel_profiles/index.conf")).asValueMap()
            ?: error("index.conf is not an object")
        val entries = index["profiles"].asValueList().orEmpty()
            .mapNotNull { it.asValueMap() }
            .mapNotNull { entry ->
                val release = entry["release"] as? String ?: return@mapNotNull null
                val file = entry["file"] as? String ?: return@mapNotNull null
                release to file
            }

        var blocks = 0
        var way2 = 0
        var kdpBlocks = 0
        var sample: ValueMap? = null
        for ((release, file) in entries) {
            val authored = HoconSupport.parseValue(loader.load("kernel_profiles/$file"))
                .asValueMap() ?: continue
            val document = authored
            val raw = document["timer"] ?: continue
            if ((document["kernel"] as? Map<*, *>)?.get("kdp") == true) {
                kdpBlocks++
                val (_, errors) = Timer98260.parse(raw)
                assertTrue("$release: $errors", errors.isEmpty())
                assertFalse("$release: a KDP timer block must not be offered", Timer98260.fakeSupported(document))
                continue
            }
            blocks++
            val (config, errors) = Timer98260.parse(raw)
            assertTrue("$release: $errors", errors.isEmpty())
            requireNotNull(config) { "$release: timer block did not parse" }
            if (Timer98260.fakeSupported(document)) way2++
            if (sample == null) sample = document
        }

        assertTrue("no non-KDP bundled timer blocks parsed", blocks > 0)
        assertEquals("a bundled KDP profile must not carry a timer block", 0, kdpBlocks)
        /* Pin the KDP refusal rule: no KDP profile carries a timer block now,
         * so mark a valid bundled document KDP and require fakeSupported to
         * refuse it. */
        val sampleDocument = requireNotNull(sample) { "no timer-bearing bundled document" }
        val kdpDocument = LinkedHashMap(sampleDocument).apply {
            val kernel = LinkedHashMap(sampleDocument["kernel"].asValueMap())
            kernel["kdp"] = true
            this["kernel"] = kernel
        }
        assertFalse("a KDP document must not offer the timer fake path", Timer98260.fakeSupported(kdpDocument))
        /* Every bundled block is the complete way-2 group: a real-only block
         * parses but is inert (the picker never offers the timer from it), so
         * shipping one would be a silent no-op. */
        assertEquals("every bundled timer block must be way 2", blocks, way2)
    }
}
