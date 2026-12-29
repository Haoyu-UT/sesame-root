package com.sesame.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class HandoffOptionsPlumbingTest {
    @Test
    fun `cleanLateLoad option emits handoff-options JSON only when set`() {
        assertEquals(emptyList<String>(), RunDocumentCutter.handoffOptionsCommandArgs(RunDocumentCutter.Options(mode = "ghostlock")))
        val args = RunDocumentCutter.handoffOptionsCommandArgs(
            RunDocumentCutter.Options(mode = "ghostlock", cleanLateLoad = true),
        )
        assertEquals(listOf("--handoff-options", "{\"clean_late_load\":true}"), args)
        val override = RunDocumentCutter.handoffOptionsCommandArgs(
            RunDocumentCutter.Options(mode = "ghostlock", cleanLateLoad = false, handoffOptionsOverrideJson = "{\"clean_late_load\":true}"),
        )
        assertEquals(listOf("--handoff-options", "{\"clean_late_load\":true}"), override)
    }

    @Test
    fun `stageSelprobeFile copies executable probe and refuses missing source`() {
        val dir = java.nio.file.Files.createTempDirectory("selprobe-stage").toFile()
        try {
            val src = File(dir, "src.so").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
            val dest = File(dir, "guard-assets")
            assertFalse(stageSelprobeFile(File(dir, "missing.so"), dest))
            assertTrue(stageSelprobeFile(src, dest))
            val out = File(dest, "libselprobe.so")
            assertTrue(out.isFile && out.canExecute() && out.canRead())
            assertTrue(out.readBytes().contentEquals(src.readBytes()))
        } finally {
            dir.deleteRecursively()
        }
    }
}
