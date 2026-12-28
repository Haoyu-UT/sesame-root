package com.sesame.app.data

import android.app.Application
import androidx.core.content.edit
import com.sesame.app.data.profile.Timer98260
import kotlinx.coroutines.runBlocking
import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * The timer tool's input is the canonical backend document (W2 §1.5). The
 * entry's applicability fact is the presence of the `timer` block; the
 * renderer must emit it under its top-level key with the running release.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TimerDocumentTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val diting = "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284"
    private val ditingFile = "$diting.conf"

    private data class Entry(val release: String, val file: String)

    private fun builtinEntries(): List<Entry> {
        val index = HoconSupport.parseValue(
            AssetConfigLoader(context).load("kernel_profiles/index.conf"),
        ).asValueMap() ?: error("index.conf is not an object")
        return index["profiles"].asValueList().orEmpty()
            .mapNotNull { it.asValueMap() }
            .mapNotNull { entry ->
                val release = entry["release"] as? String ?: return@mapNotNull null
                val file = entry["file"] as? String ?: return@mapNotNull null
                Entry(release, file)
            }
            .filterNot { it.release.endsWith("-template") }
    }

    private fun controllerFor(file: String): AndroidProfileConfigController {
        val document = HoconSupport.parseValue(
            AssetConfigLoader(context).load("kernel_profiles/$file"),
        ).asValueMap()
        val device = document?.get("devices").asValueMap()?.keys?.firstOrNull()
        return AndroidProfileConfigController(
            context = context,
            externalProfiles = FakeExternalProfileStore(),
            preferences = context.getSharedPreferences("timer-document-$file", 0)
                .also { it.edit().clear().commit() },
            deviceCodename = device,
            socName = "Qualcomm SM8475",
        )
    }

    /** The run document the timer route cuts for [controller]'s profile. */
    private suspend fun timerRunDocument(
        controller: AndroidProfileConfigController,
        release: String,
    ): JSONObject? {
        val config = controller.load(release)
        if (config.routeCandidates.none { it.timer }) return null
        val source = controller.nativeSourceDocument(config, emptyList()) ?: return null
        val out = File.createTempFile("timer-run", ".json").apply { deleteOnExit() }
        val mode = if (config.kdp) "timer_kdp" else "timer"
        val text = runCatching {
            RunDocumentCutter.cut(
                String(source.bytes, Charsets.UTF_8),
                RunDocumentCutter.Options(
                    mode = mode,
                    endgame = "handoff",
                    release = release,
                    deviceCandidates = listOf("diting", "a16"),
                    socFamily = "qcom",
                ),
                out,
            )
        }.getOrNull() ?: return null
        return JSONObject(text)
    }

    @Test
    fun `the diting document carries the timer block and the exact release`() = runBlocking {
        val json = timerRunDocument(controllerFor(ditingFile), diting)
        assertNotNull("no timer document for $diting", json)
        assertTrue("the timer block is missing", json!!.has("timer"))
        assertEquals(diting, json.getString("release"))
        assertEquals("core_state", json.getJSONObject("timer").getString("trigger"))
        assertEquals("timer", json.getString("mode"))
        assertEquals("libtimer.so", json.getString("backend"))
        assertEquals("handoff", json.getString("endgame"))
        /* One document for every backend: the engine blocks are siblings and
         * the tool reads only `timer` (plus the shared `kernel` facts). */
        assertTrue(json.has("kernel"))
        assertTrue(json.has("ghostlock"))
        assertTrue(!json.has("route"))
        assertTrue(!json.has("timer_98260"))
    }

    @Test
    fun `a KDP profile produces no timer document`() = runBlocking {
        val a16 = "6.12.23-android16-5-abA165MUBS6CYL1-4k"
        assertNull(timerRunDocument(controllerFor("$a16.conf"), a16))
    }

    private fun kdpSafeTimerDocument(): ValueMap {
        val a16 = "6.12.23-android16-5-abA165MUBS6CYL1-4k"
        val document = checkNotNull(
            HoconSupport.parseValue(
                AssetConfigLoader(context).load("kernel_profiles/$a16.conf"),
            ).asValueMap(),
        )
        val kernel = checkNotNull(document["kernel"].asValueMap())
        kernel["pipe"] = valueMapOf(
            "anon_pipe_buf_ops" to "0x1168c10",
            "info_size" to 184L, "info_alloc" to 192L, "bufs" to 168L,
            "head" to 96L, "tail" to 100L, "buffer_size" to 40L,
            "ring_bytes" to 640L, "buffer_page" to 0L, "buffer_offset" to 8L,
            "buffer_len" to 12L, "buffer_ops" to 16L, "buffer_flags" to 24L,
            "buffer_private" to 32L, "struct_page_size" to 64L,
            "page_offset_base" to "0xffffff8000000000",
            "vmemmap_start" to "0xfffffffe00000000",
            "layout_source" to "btf",
        )
        /* The KDP-safe timer endgame facts belong to the timer block: its
         * own umh copy (the same image-derived object as ghostlock.umh) and
         * the scratch page. */
        val ghostlock = checkNotNull(document["ghostlock"].asValueMap())
        val umh = checkNotNull(ghostlock["umh"].asValueMap())
        document["timer"] = valueMapOf(
            "trigger" to "killable",
            "match_bits" to 21L,
            "sites" to valueMapOf(
                "timer" to valueMapOf("offset" to "0x1931e0"),
                "task_alloc" to valueMapOf("low_bits" to "0xac0bc"),
            ),
            "object_size" to 264L,
            "task_alloc_size" to 4800L,
            "node_offset" to 120L,
            "cred" to valueMapOf("request_size" to 176L, "alloc_size" to 192L),
            "trace" to valueMapOf("gfp" to valueMapOf("offset" to 24L, "size" to 8L)),
            "umh" to umh.copyValue(),
            "scratch" to "0x2779000",
        )
        return document
    }

    @Test
    fun `a KDP profile with the safe pipe and UMH facts offers the timer`() = runBlocking {
        val a16 = "6.12.23-android16-5-abA165MUBS6CYL1-4k"
        val external = FakeExternalProfileStore()
        external.writeImportedProfile(HoconSupport.render(kdpSafeTimerDocument()))
        val controller = AndroidProfileConfigController(
            context = context,
            externalProfiles = external,
            preferences = context.getSharedPreferences("timer-document-kdp", 0)
                .also { it.edit().clear().commit() },
            deviceCodename = "a16",
            forcedSelection = ProfileSelection.External,
        )
        val config = controller.load(a16)
        assertTrue("invalid ${config.invalidPaths}", config.invalidPaths.isEmpty())
        assertTrue(
            "candidates ${config.routeCandidates}",
            config.routeCandidates.any { it.name == Timer98260.BLOCK_KEY && it.timer },
        )
        assertTrue(controller.selectRoute(a16, Timer98260.BLOCK_KEY))
        assertTrue(config.kdp)
        val json = timerRunDocument(controller, a16)
        assertNotNull(json)
        assertTrue(json!!.has("timer"))
        assertEquals(a16, json.getString("release"))
        assertEquals("killable", json.getJSONObject("timer").getString("trigger"))
        assertEquals("timer_kdp", json.getString("mode"))
        assertEquals("libtimer.so", json.getString("backend"))
    }

    @Test
    fun `a profile without a timer block produces no document`() = runBlocking {
        val entry = builtinEntries().firstOrNull { candidate ->
            candidate.file != ditingFile &&
                AssetConfigLoader(context).load("kernel_profiles/${candidate.file}")
                    .let { !it.contains(Timer98260.BLOCK_KEY) }
        }
        if (entry == null) return@runBlocking
        assertNull(timerRunDocument(controllerFor(entry.file), entry.release))
    }
}
