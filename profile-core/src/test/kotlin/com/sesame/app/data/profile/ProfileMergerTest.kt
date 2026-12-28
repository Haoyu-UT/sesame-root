package com.sesame.app.data.profile

import com.sesame.app.data.ValueMap
import com.sesame.app.data.asValueMap
import com.sesame.app.data.valueMapOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The merge stamps the device's release after checking every layer's identity,
 * keeps the document's own blocks, and fills the tuning under
 * `ghostlock.execution`.
 */
class ProfileMergerTest {
    private val device = "6.12.23-android16-5-g5a0e85dd9db0-ab14499855-4k"
    private val foreign = "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k"

    private fun document(release: String, overrides: Map<String, Any?> = emptyMap()): ValueMap =
        valueMapOf(
            "schema_version" to 4L,
            "release" to release,
            "devices" to null,
            "kernel" to valueMapOf(
                "image_base" to null,
                "symbols" to null,
                "struct" to valueMapOf(
                    "task" to null,
                    "cred" to null,
                    "waiter" to null,
                    "rt_mutex" to null,
                    "selinux_state" to valueMapOf("enforcing" to 0L, "initialized" to 1L),
                ),
                "heap" to null,
                "dirtyfrag" to "infeasible",
                "kdp" to false,
            ),
            "ghostlock" to valueMapOf(
                "syscall" to "select_stack",
                "carrier" to null,
                "anchor" to valueMapOf(
                    "image" to null, "bytes" to null, "stride" to null, "scratch" to 44279296L,
                ),
                "syscalls" to valueMapOf(
                    "select_stack" to valueMapOf(
                        "native" to valueMapOf("waiter_shift" to 1L),
                        "compat" to null,
                    ),
                    "sigreturn" to null,
                    "multicast_waiter" to null,
                    "tcp_zerocopy" to null,
                ),
                "module" to null,
                "execution" to valueMapOf("race" to valueMapOf("route_wait_ms" to 1000L)),
            ),
            "timer" to null,
        ).apply { putAll(overrides) }

    @Test
    fun `a foreign imported profile is wrong_image, not a value dispute`() {
        val error = assertThrows(IllegalArgumentException::class.java) {
            ProfileMerger.resolveMerged(
                deviceRelease = device,
                builtin = document(device),
                imported = valueMapOf("release" to foreign),
                tuningExecution = null,
                routePresets = emptyMap(),
            )
        }
        assertTrue(error.message!!.contains("wrong_image"))
        assertTrue(error.message!!.contains(foreign))
        assertTrue(error.message!!.contains(device))
    }

    @Test
    fun `the kernel blocks survive the merge`() {
        val resolved = ProfileMerger.resolveMerged(
            deviceRelease = device,
            builtin = document(device),
            imported = null,
            tuningExecution = null,
            routePresets = emptyMap(),
        )
        val kernel = resolved["kernel"].asValueMap()!!
        assertEquals(1L, ((kernel["struct"] as ValueMap)["selinux_state"] as ValueMap)["initialized"])
        val anchor = (resolved["ghostlock"] as ValueMap)["anchor"].asValueMap()!!
        assertEquals(44279296L, (anchor["scratch"] as Number).toLong())
    }

    @Test
    fun `a matching imported profile still merges`() {
        val imported = document(device).apply {
            (this["timer"] as? Any?)?.let { }
            put("timer", valueMapOf(
                "trigger" to "killable",
                "match_bits" to 21L,
                "sites" to valueMapOf(
                    "timer" to valueMapOf("offset" to "0x191af8"),
                    "task_alloc" to valueMapOf("low_bits" to "0xab680"),
                ),
                "object_size" to 264L,
                "task_alloc_size" to 4800L,
                "node_offset" to 120L,
                "cred" to valueMapOf("request_size" to 176L, "alloc_size" to 192L),
                "trace" to valueMapOf("gfp" to valueMapOf("offset" to 24L, "size" to 8L)),
            ))
        }
        val resolved = ProfileMerger.resolveMerged(
            deviceRelease = device,
            builtin = document(device),
            imported = imported,
            tuningExecution = null,
            routePresets = emptyMap(),
        )
        assertEquals(device, resolved["release"])
        assertEquals(21L, ((resolved["timer"] as ValueMap)["match_bits"] as Number).toLong())
    }

    private fun timerBlock(): ValueMap = valueMapOf(
        "trigger" to "killable",
        "match_bits" to 21L,
        "sites" to valueMapOf(
            "timer" to valueMapOf("offset" to "0x191af8"),
            "task_alloc" to valueMapOf("low_bits" to "0xab680"),
        ),
        "object_size" to 264L,
        "task_alloc_size" to 4800L,
        "node_offset" to 120L,
        "cred" to valueMapOf("request_size" to 176L, "alloc_size" to 192L),
        "trace" to valueMapOf("gfp" to valueMapOf("offset" to 24L, "size" to 8L)),
    )

    private fun pipeBlock(): ValueMap = valueMapOf(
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

    private fun umhBlock(): ValueMap = valueMapOf(
        "text_base_delta" to 0L, "exec_work" to 1L, "work_func" to 24L,
        "subprocess_info" to valueMapOf(
            "complete" to 48L, "path" to 56L, "argv" to 64L, "envp" to 72L,
            "wait" to 80L, "init" to 88L, "cleanup" to 96L,
        ),
        "completion" to valueMapOf("done" to 0L, "wait" to 8L, "task_list" to 16L),
        "host" to valueMapOf("binder" to valueMapOf("symbol" to 36908480L)),
    )

    private fun kdpSafeFacts(document: ValueMap): ValueMap = document.apply {
        val kernel = this["kernel"] as ValueMap
        kernel["kdp"] = true
        kernel["image_base"] = "0xffffffc008000000"
        kernel["pipe"] = pipeBlock()
        /* The KDP-safe endgame facts belong to the timer block (its own umh
         * copy and scratch); ghostlock is not read for them. */
        val timer = (this["timer"] as? ValueMap) ?: timerBlock()
        timer["umh"] = umhBlock()
        timer["scratch"] = "0x24ee000"
        this["timer"] = timer
        this["ghostlock"] = null
        this["devices"] = valueMapOf(
            "gts10u" to valueMapOf(
                "phys" to valueMapOf("load" to "0x40000000", "offset" to "0x40000000"),
            ),
        )
    }

    @Test
    fun `a KDP document keeps the timer block and the verifier treats it as absent`() {
        val kdp = document(device).apply {
            (this["kernel"] as ValueMap)["kdp"] = true
            put("timer", timerBlock())
        }
        val resolved = ProfileMerger.resolveMerged(
            deviceRelease = device,
            builtin = kdp,
            imported = null,
            tuningExecution = null,
            routePresets = emptyMap(),
        )
        assertEquals(21L, ((resolved["timer"] as ValueMap)["match_bits"] as Number).toLong())
        val report = ProfileVerification.verify(resolved, VerifyOptions(requireStride = false))
        assertFalse(report.timerSupported)
        assertFalse("timer" in report.pipelineOrder)
        /* Without the KDP-safe facts the timer-only document selects no engine
         * at the verifier; the merger no longer nulls the block itself. */
        val timerOnly = document(device).apply {
            (this["kernel"] as ValueMap)["kdp"] = true
            put("ghostlock", null)
            put("timer", timerBlock())
        }
        val timerOnlyResolved = ProfileMerger.resolveMerged(
            deviceRelease = device,
            builtin = timerOnly,
            imported = null,
            tuningExecution = null,
            routePresets = emptyMap(),
        )
        assertTrue(
            ProfileVerification.verify(timerOnlyResolved, VerifyOptions(requireStride = false))
                .errors.any { it.message.contains("selects no engine") },
        )
    }

    @Test
    fun `a KDP document with the safe pipe and UMH facts keeps the timer block`() {
        val kdp = kdpSafeFacts(document(device).apply { put("timer", timerBlock()) })
        val resolved = ProfileMerger.resolveMerged(
            deviceRelease = device,
            builtin = kdp,
            imported = null,
            tuningExecution = null,
            routePresets = emptyMap(),
        )
        assertEquals(21L, ((resolved["timer"] as ValueMap)["match_bits"] as Number).toLong())
        assertTrue(
            "timer" in ProfileVerification.verify(resolved, VerifyOptions(requireStride = false))
                .pipelineOrder,
        )
    }

    @Test
    fun `an older schema layer is refused before the merge stamps v4`() {
        val old = document(device).apply { put("schema_version", 2L) }
        val error = assertThrows(IllegalArgumentException::class.java) {
            ProfileMerger.resolveMerged(
                deviceRelease = device,
                builtin = old,
                imported = null,
                tuningExecution = null,
                routePresets = emptyMap(),
            )
        }
        assertEquals(ProfileResolver.schemaErrorMessage(2), error.message)
    }
}
