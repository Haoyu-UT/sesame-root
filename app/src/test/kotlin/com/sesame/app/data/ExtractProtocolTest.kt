package com.sesame.app.data

import com.sesame.app.domain.model.ExtractAnswer
import com.sesame.app.domain.model.ExtractFrame
import com.sesame.app.domain.model.ExtractQuestion
import com.sesame.app.domain.model.ExtractRegionGrade
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The interactive JSON-lines protocol: every question kind the extractor emits
 * (`--interactive-protocol json`) parses into the typed question the UI
 * presents, and every UI answer encodes into the line the backend accepts.
 * Frames below are the extractor's actual output shapes (the lock_source and
 * stride frames are taken verbatim from a host session on the diting image).
 */
class ExtractProtocolTest {
    @Test
    fun `parses the calibration sidecar question`() {
        val frame = ExtractProtocol.parseLine(
            """{"type":"ask","id":1,"kind":"sidecar","image":"xbl_config","role":"recommended","reason":"calibration","skip_outcome":"default_phys"}""",
        )
        val q = (frame as ExtractFrame.Ask).question as ExtractQuestion.Sidecar
        assertEquals(1L, q.id)
        assertEquals("xbl_config", q.image)
        assertEquals("recommended", q.role)
        assertEquals("calibration", q.reason)
        assertEquals("default_phys", q.skipOutcome)
    }

    @Test
    fun `parses the lock source question with its anchor grade`() {
        val frame = ExtractProtocol.parseLine(
            """{"type":"ask","id":3,"kind":"lock_source","anchor_name":"dump_skip.zeroes","anchor":{"image":44279184,"bytes":4096,"stride":32},"anchor_grade":"safe"}""",
        )
        val q = (frame as ExtractFrame.Ask).question as ExtractQuestion.LockSource
        assertEquals(3L, q.id)
        assertEquals("dump_skip.zeroes", q.anchorName)
        assertEquals(44279184L, q.anchor?.image)
        assertEquals(4096L, q.anchor?.bytes)
        assertEquals(32L, q.anchor?.stride)
        assertEquals(ExtractRegionGrade.SAFE, q.anchorGrade)
    }

    @Test
    fun `parses the lock plan question with a page row and grades`() {
        val frame = ExtractProtocol.parseLine(
            """{"type":"ask","id":10,"kind":"lock_plan","page_offered":true,"options":[{"id":"plan:0","label":"__dump_skip.zeroes + s3c24xx_serial_ports","anchor_name":"__dump_skip.zeroes","scratch_source":"s3c24xx_serial_ports","conditioned":true,"grade":"review","anchor":{"image":4096,"bytes":2048,"stride":16},"scratch":8192}]}""",
        )
        val q = (frame as ExtractFrame.Ask).question as ExtractQuestion.LockPlan
        assertEquals(10L, q.id)
        assertTrue(q.pageOffered)
        val option = q.options.single()
        assertEquals("plan:0", option.id)
        assertEquals("__dump_skip.zeroes", option.anchorName)
        assertEquals("s3c24xx_serial_ports", option.scratchSource)
        assertTrue(option.conditioned)
        assertEquals(ExtractRegionGrade.REVIEW, option.grade)
        assertEquals(4096L, option.anchor?.image)
        assertEquals(8192L, option.scratch)
    }

    @Test
    fun `parses the device and soc family questions`() {
        val device = ExtractProtocol.parseLine("""{"type":"ask","id":1,"kind":"device"}""")
        assertEquals(1L, ((device as ExtractFrame.Ask).question as ExtractQuestion.Device).id)
        val soc = ExtractProtocol.parseLine(
            """{"type":"ask","id":2,"kind":"soc_family","options":["qcom","mtk","google","xring","unknown"]}""",
        )
        val q = (soc as ExtractFrame.Ask).question as ExtractQuestion.SocFamily
        assertEquals(listOf("qcom", "mtk", "google", "xring", "unknown"), q.options)
    }

    @Test
    fun `parses the stride question with KernelSnitch evidence`() {
        val frame = ExtractProtocol.parseLine(
            """{"type":"ask","id":4,"kind":"stride","release":"5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284","min":64,"max":8192,"document":"schema_version = 4\n","root_measured":960,"probe":{"candidates":[{"value":960,"votes":2,"samples":2,"objects_per_slab":34}],"rounds":2,"samples":2,"gcd":960,"decided":true,"recommended":960,"confirmed":960,"level":"confirmed","reason":{"kind":"confirmed_agree","samples":2}}}""",
        )
        val q = (frame as ExtractFrame.Ask).question as ExtractQuestion.Stride
        assertEquals(4L, q.id)
        assertEquals(64L, q.min)
        assertEquals(8192L, q.max)
        assertEquals(960, q.rootMeasured)
        val probe = requireNotNull(q.probe)
        assertEquals(2, probe.rounds)
        assertEquals(2, probe.samples)
        assertEquals(960L, probe.gcd)
        assertTrue(probe.decided)
        val candidate = probe.candidates.single()
        assertEquals(960, candidate.value)
        assertEquals(2, candidate.votes)
        assertEquals(2, candidate.samples)
        assertEquals(34, candidate.objectsPerSlab)
    }

    @Test
    fun `parses the stride question without probe evidence`() {
        val frame = ExtractProtocol.parseLine(
            """{"type":"ask","id":4,"kind":"stride","release":"5.10.236","min":64,"max":8192,"document":"x"}""",
        )
        val q = (frame as ExtractFrame.Ask).question as ExtractQuestion.Stride
        assertNull(q.rootMeasured)
        assertNull(q.probe)
    }

    @Test
    fun `parses the result frame`() {
        val ok = ExtractProtocol.parseLine(
            """{"type":"result","exit":0,"document_path":"/data/user/0/com.sesame.app/files/generated_profile.conf","error":null}""",
        ) as ExtractFrame.Result
        assertEquals(0, ok.exit)
        assertEquals("/data/user/0/com.sesame.app/files/generated_profile.conf", ok.documentPath)
        assertNull(ok.error)

        val failed = ExtractProtocol.parseLine(
            """{"type":"result","exit":2,"document_path":"/tmp/p.conf","error":"generated profile failed validation:\n  kernel.heap.stride: missing"}""",
        ) as ExtractFrame.Result
        assertEquals(2, failed.exit)
        assertTrue(failed.error!!.contains("kernel.heap.stride"))
    }

    @Test
    fun `blank lines parse to null and unknown frames throw`() {
        assertNull(ExtractProtocol.parseLine("   "))
        assertTrue(runCatching { ExtractProtocol.parseLine("""{"type":"ask","id":1,"kind":"nope"}""") }.isFailure)
        assertTrue(runCatching { ExtractProtocol.parseLine("""{"type":"other"}""") }.isFailure)
        assertTrue(runCatching { ExtractProtocol.parseLine("not json") }.isFailure)
    }

    @Test
    fun `encodes every answer shape`() {
        assertEquals(
            """{"id":7,"choice":"skip"}""",
            ExtractProtocol.encodeAnswer(7, ExtractAnswer.Skip),
        )
        assertEquals(
            """{"id":7,"choice":"plan:1"}""",
            ExtractProtocol.encodeAnswer(7, ExtractAnswer.Pick("plan:1")),
        )
        assertEquals(
            """{"id":7,"choice":"value","value":960}""",
            ExtractProtocol.encodeAnswer(7, ExtractAnswer.Value(960)),
        )
        assertEquals(
            """{"id":7,"choice":"text","text":"diting"}""",
            ExtractProtocol.encodeAnswer(7, ExtractAnswer.Text("diting")),
        )
        val attach = ExtractProtocol.encodeAnswer(7, ExtractAnswer.Attach("/a/b\"c.img"))
        assertEquals(
            """{"id":7,"choice":"attach","path":"/a/b\"c.img"}""",
            attach,
        )
    }
}
