package com.sesame.app.data

import android.app.Application
import androidx.core.content.edit
import com.sesame.app.data.profile.OverlayFact
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Every app caller of the unified verifier (`ghostlock-extract --verify-profile`)
 * is exercised here at least once: the controller's load/invalidPaths, the
 * overlay run document, the generation probe frame, and the timer document.
 * The remaining callers are covered by ProfileResolverTest (validateMerged),
 * ModuleBlockTest, Timer98260Test, ControllerOverrideTest (renderMerged),
 * ProfileBranchValidationTest (external import), BuiltinProfilesTest and
 * TimerDocumentTest.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class UnifiedVerifierCallerTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val release = "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284"

    private fun assetDocument(): ValueMap {
        val text = AssetConfigLoader(context).load("kernel_profiles/$release.conf")
        return checkNotNull(HoconSupport.parseValue(text).asValueMap())
    }

    private fun controller(
        external: FakeExternalProfileStore = FakeExternalProfileStore(),
        forcedSelection: ProfileSelection? = ProfileSelection.Bundled(release),
    ): AndroidProfileConfigController = AndroidProfileConfigController(
        context = context,
        externalProfiles = external,
        preferences = context.getSharedPreferences("unified-verifier-caller", 0)
            .also { it.edit().clear().commit() },
        deviceCodename = "diting",
        socName = "Qualcomm SM8475",
        forcedSelection = forcedSelection,
    )

    @Test
    fun `controller load carries the verifier's invalid paths`() = runBlocking {
        val external = FakeExternalProfileStore()
        val document = assetDocument()
        val heap = checkNotNull(
            (document["kernel"] as ValueMap)["heap"].asValueMap(),
        )
        heap["stride"] = 7L // outside the verifier's 64..8192 range
        external.writeImportedProfile(HoconSupport.render(document))
        val config = controller(external, ProfileSelection.External).load(release)
        assertTrue(config.hasProfile)
        assertTrue(
            "invalidPaths=${config.invalidPaths}",
            config.invalidPaths.contains("kernel.heap.stride"),
        )
    }

    @Test
    fun `the generation probe frame allows a null stride and refuses a bad one`() {
        val document = assetDocument()
        val heap = checkNotNull(
            (document["kernel"] as ValueMap)["heap"].asValueMap(),
        )
        heap["stride"] = null
        val probeText = HoconSupport.render(document)
        val controller = controller()
        assertNotNull(
            "the probe frame (requireStride=false) must accept a null stride",
            controller.nativeDocumentFor(probeText, release),
        )
        heap["stride"] = 7L
        assertNull(controller.nativeDocumentFor(HoconSupport.render(document), release))
    }

    @Test
    fun `the overlay run document refuses a value the verifier rejects`() = runBlocking {
        val controller = controller()
        val config = controller.load(release)
        assertNull(
            controller.nativeDocumentWithOverlay(
                config,
                "dirtyfrag",
                false,
                listOf(OverlayFact("kernel.heap.stride", 7L, "root-slabinfo")),
            ),
        )
    }

    @Test
    fun `the timer document uses the verifier's timer verdict`() = runBlocking {
        val external = FakeExternalProfileStore()
        val document = assetDocument()
        val timer = checkNotNull(document["timer"].asValueMap())
        timer["object_size"] = 8L // outside the verifier's 16..4096 range
        external.writeImportedProfile(HoconSupport.render(document))
        val controller = controller(external, ProfileSelection.External)
        val config = controller.load(release)
        assertTrue(
            "the verifier must report the timer field, invalidPaths=${config.invalidPaths}",
            config.invalidPaths.any { it.startsWith("timer.object_size") },
        )
        val source = checkNotNull(controller.nativeSourceDocument(config, emptyList()))
        val out = java.io.File.createTempFile("timer-verdict", ".json").apply { deleteOnExit() }
        val cut = runCatching {
            RunDocumentCutter.cut(
                String(source.bytes, Charsets.UTF_8),
                RunDocumentCutter.Options(
                    mode = "timer",
                    endgame = "handoff",
                    release = release,
                    deviceCandidates = listOf("diting"),
                    socFamily = "qcom",
                ),
                out,
            )
        }
        assertTrue("the cut must refuse the verifier-rejected timer", cut.isFailure)
    }
}
