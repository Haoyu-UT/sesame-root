package com.sesame.app.data.profile

/**
 * The cleaned profile schema (v4) and its derivations.
 *
 * The document is one tree: `devices`, `kernel`, one block per engine
 * (`ghostlock`, `timer`). Every declared key is present; a key with no value
 * is `null` (never omitted), and a block may itself be null. Validation is not
 * implemented here: [validateMerged] delegates to the unified extractor
 * verifier ([ProfileVerification], `ghostlock-extract --verify-profile`), the
 * single owner of the document rules.
 */
object ProfileResolver {
    /** The one accepted document schema. */
    const val ProfileSchemaVersion = 4

    /** The one refusal sentence for a non-v4 document (import and run paths). */
    fun schemaErrorMessage(schema: Int?): String =
        "unsupported profile schema ${schema ?: "absent"}; " +
            "this build reads schema $ProfileSchemaVersion"

    /** The fixed syscall vocabulary, in the picker's display order. */
    val Syscalls = listOf("select_stack", "sigreturn", "multicast_waiter", "tcp_zerocopy")

    /** The carrier pair every branch states. */
    val Carriers = listOf("native", "compat")

    const val TimerKey = "timer"
    const val GhostlockKey = "ghostlock"
    const val KernelKey = "kernel"

    /** True when [document] is the cleaned shape rather than the old layout. */
    fun isCleanedShape(document: Map<String, Any?>): Boolean =
        document[KernelKey] is Map<*, *>

    /** True when the kernel block declares Samsung KDP (`kdp = true`). */
    fun kdpEnabled(document: Map<*, *>): Boolean =
        (document[KernelKey] as? Map<*, *>)?.get("kdp") == true

    /** True when `kernel.symbols.kptr_restrict` carries a non-zero offset.
     * Optional for older profiles; needed by the vivo hooks_defend neutraliser
     * only when kptr_restrict is 2. */
    fun hasKptrRestrictSymbol(document: Map<*, *>): Boolean {
        val kernel = document[KernelKey] as? Map<*, *> ?: return false
        val symbols = kernel["symbols"] as? Map<*, *> ?: return false
        val value = symbols["kptr_restrict"]
        return when (value) {
            is Number -> value.toLong() != 0L
            is String -> {
                val text = value.trim()
                val parsed = if (text.startsWith("0x", ignoreCase = true)) {
                    text.substring(2).toLongOrNull(16)
                } else {
                    text.toLongOrNull()
                }
                parsed != null && parsed != 0L
            }
            else -> false
        }
    }

    // ---- validation -------------------------------------------------------

    /**
     * Validates one cleaned document through the unified extractor verifier
     * (`ghostlock-extract --verify-profile`). There is no Kotlin copy of the
     * rules: [ProfileVerification] owns the call and maps the report back.
     *
     * [requireStride] is false only for the generation flow's **probe frame**:
     * the frame is the measurement request itself, so the stride it is meant
     * to measure is legitimately absent (the run/import/export callers keep
     * the default).
     */
    fun validateMerged(
        document: Map<String, Any?>,
        requireStride: Boolean = true,
    ): List<ConfigError> =
        ProfileVerification.verify(
            document,
            VerifyOptions(requireStride = requireStride),
        ).errors

    // ---- derivations ------------------------------------------------------

    /** The fixed ladder (decision 4), derived from the document. */
    fun pipelineOrder(document: Map<String, Any?>): List<String> {
        val ghostlock = document[GhostlockKey] as? Map<*, *>
        val kernel = document[KernelKey] as? Map<*, *>
        val kdp = kernel?.get("kdp") == true
        /* On KDP the timer block is effective only when the KDP-safe pipe +
         * UMH facts are complete (plain KDP has no credential endgame); the
         * mirror of the extractor's timer_kdp_supported. */
        val timer = if (kdp) {
            if (kdpTimerSupported(document)) document[TimerKey] as? Map<*, *> else null
        } else {
            document[TimerKey] as? Map<*, *>
        }
        if (ghostlock == null) return if (timer != null) listOf("timer") else emptyList()
        if (ghostlock["module"] is Map<*, *>) return listOf("module")
        /* On a KDP image the full chain is the KDP-safe UMH stage: it runs the
         * kernel's own helper with init_cred, so it is viable when the stage's
         * facts (including the delivery probe) are complete. A KDP document
         * with a hollow stage keeps today's DirtyFrag-only refusal, and a
         * complete one offers both deliveries (the superset rule). */
        if (kdp) {
            /* The KDP-safe UMH stage is available when its facts are
             * complete; the carrier pair is selected by the engine at
             * exploit time (post-W1), and the optional
             * devices.<id>.umh_carrier_nodes override does not gate it.
             * DirtyFrag is a preference when feasible, not a hard gate. */
            val dirty = kernel?.get("dirtyfrag") == "feasible"
            val umhAvailable = umhStageComplete(document)
            val order = mutableListOf<String>()
            if (dirty) order.add("dirtyfrag")
            if (umhAvailable) order.add("ghostlock")
            return order
        }
        val verdict = kernel?.get("dirtyfrag") as? String
        return if (verdict == "feasible") listOf("dirtyfrag", "ghostlock") else listOf("ghostlock")
    }

    /** The optional carrier pair override (`devices.<id>.umh_carrier_nodes`), or empty. */
    fun carrierNodes(document: Map<String, Any?>): List<String> {
        val devices = document["devices"] as? Map<*, *> ?: return emptyList()
        val entry = devices.values.firstOrNull() as? Map<*, *> ?: return emptyList()
        val raw = entry["umh_carrier_nodes"] as? List<*> ?: return emptyList()
        if (raw.size != 2) return emptyList()
        val first = raw[0] as? String ?: return emptyList()
        val second = raw[1] as? String ?: return emptyList()
        if (!first.startsWith("/") || !second.startsWith("/")) return emptyList()
        return listOf(first, second)
    }

    /**
     * The `kernel.pipe` carrier block's completeness
     * (`docs/analysis/pipe-rw-carrier-plan.md`): every key present with a
     * numeric/address value. Mirrors the extractor validator's
     * `pipe_facts_complete`.
     */
    fun pipeFactsComplete(document: Map<String, Any?>): Boolean {
        val kernel = document[KernelKey] as? Map<*, *> ?: return false
        val pipe = kernel["pipe"] as? Map<*, *> ?: return false
        val addressKeys = listOf("anon_pipe_buf_ops", "page_offset_base", "vmemmap_start")
        val numberKeys = listOf(
            "info_size", "info_alloc", "bufs", "head", "tail", "buffer_size",
            "ring_bytes", "buffer_page", "buffer_offset", "buffer_len", "buffer_ops",
            "buffer_flags", "buffer_private", "struct_page_size",
        )
        val source = pipe["layout_source"]
        return addressKeys.all { unsigned(pipe[it]) != null } &&
            numberKeys.all { number(pipe[it]) != null } &&
            (source == "btf" || source == "5.10-template")
    }

    /** True when the kernel block states a non-null `pipe` member. */
    fun pipeFactsStated(document: Map<String, Any?>): Boolean {
        val kernel = document[KernelKey] as? Map<*, *> ?: return false
        return kernel.containsKey("pipe") && kernel["pipe"] != null
    }

    /**
     * The native `has_umh()` mirror: the KDP-safe stage is armed only when its
     * core facts and one R/W carrier are complete. The carrier is the
     * node-free pipe (`kernel.pipe`) when the document states it, else the
     * legacy miscdevice/simple_attr carrier + delivery probe. A stated but
     * incomplete `pipe` block fails closed.
     */
    fun umhStageComplete(document: Map<String, Any?>): Boolean {
        val umh = (document[GhostlockKey] as? Map<*, *>)?.get("umh") as? Map<*, *>
            ?: return false
        val sub = umh["subprocess_info"] as? Map<*, *> ?: return false
        val comp = umh["completion"] as? Map<*, *> ?: return false
        fun has(map: Map<*, *>, key: String) = map[key] != null
        val core = has(umh, "text_base_delta") && has(umh, "exec_work") &&
            has(umh, "work_func") &&
            listOf("complete", "path", "argv", "envp", "wait", "init", "cleanup")
                .all { has(sub, it) } &&
            listOf("done", "wait", "task_list").all { has(comp, it) }
        if (!core) return false
        val delivery = umh["delivery"] as? Map<*, *> ?: return false
        if (!listOf("entry_data", "value").all { has(delivery, it) }) return false
        if (pipeFactsStated(document)) return pipeFactsComplete(document)
        val carrier = umh["carrier"] as? Map<*, *> ?: return false
        return listOf(
            "misc_list", "uinput_misc", "simple_attr_write", "simple_attr_read",
            "debugfs_u64_set", "debugfs_u64_get", "default_llseek",
            "miscdevice_minor", "miscdevice_fops", "miscdevice_list",
            "simple_attr_set", "simple_attr_data", "simple_attr_fmt",
            "simple_attr_mutex", "fops_owner", "fops_llseek", "fops_read",
            "fops_write",
        ).all { has(carrier, it) }
    }

    /**
     * The extractor validator's `timer_kdp_supported` mirror: on a KDP image
     * the timer route runs only when the KDP-safe facts are all present
     * (`kernel.pipe`, the timer's own `umh` copy with a host symbol and its
     * `scratch` page, `kernel.image_base`, the device physical load). The
     * KDP endgame facts live in the `timer` block; nothing is read from
     * `ghostlock`. Whether the timer block itself is complete and valid stays
     * the unified verifier's decision.
     */
    fun kdpTimerSupported(document: Map<String, Any?>): Boolean {
        val kernel = document[KernelKey] as? Map<*, *> ?: return false
        if (kernel["kdp"] != true) return false
        if (unsigned(kernel["image_base"]) == null) return false
        if (!pipeFactsComplete(document)) return false
        val devices = document["devices"] as? Map<*, *> ?: return false
        val phys = devices.values
            .firstNotNullOfOrNull { (it as? Map<*, *>)?.get("phys") as? Map<*, *> }
            ?: return false
        val load = unsigned(phys["load"])
        if (load == null || load == 0uL) return false
        val timer = document[TimerKey] as? Map<*, *> ?: return false
        val scratch = unsigned(timer["scratch"])
        if (scratch == null || scratch == 0uL) return false
        val umh = timer["umh"] as? Map<*, *> ?: return false
        fun has(map: Map<*, *>, key: String) = map[key] != null
        val sub = umh["subprocess_info"] as? Map<*, *> ?: return false
        val comp = umh["completion"] as? Map<*, *> ?: return false
        val core = listOf("text_base_delta", "exec_work", "work_func").all { has(umh, it) } &&
            listOf("complete", "path", "argv", "envp", "wait", "init", "cleanup")
                .all { has(sub, it) } &&
            listOf("done", "wait", "task_list").all { has(comp, it) }
        if (!core) return false
        val hosts = umh["host"] as? Map<*, *> ?: return false
        return listOf("binder", "key_gc").any { name ->
            val symbol = unsigned((hosts[name] as? Map<*, *>)?.get("symbol"))
            symbol != null && symbol != 0uL
        }
    }

    /**
     * True when the document carries the KDP runtime-slide leak recipe
     * (`ghostlock.umh.slide_leak`, docs/analysis/phys-slide-oracle-plan.md).
     * Its shape and the KDP requirement are enforced by the unified Rust
     * verifier; the app only needs presence for the Shizuku pre-flight.
     */
    fun hasSlideLeak(document: Map<String, Any?>): Boolean {
        val ghostlock = document[GhostlockKey] as? Map<*, *> ?: return false
        val umh = ghostlock["umh"] as? Map<*, *> ?: return false
        return umh["slide_leak"] is Map<*, *>
    }

    /** True when the chain needs W1 (module and timer do not). */
    fun requiresW1(order: List<String>): Boolean =
        order.any { it == "ghostlock" || it == "dirtyfrag" }

    /** The branch's declared carriers, in the fixed pair order. */
    fun carriersOf(branch: Map<*, *>?): List<String> {
        if (branch == null) return emptyList()
        return Carriers.filter { branch[it] is Map<*, *> }
    }

    /** Every syscall branch the document declares, in the display order. */
    fun syscallsOf(document: Map<String, Any?>): List<Pair<String, List<String>>> {
        val ghostlock = document[GhostlockKey] as? Map<*, *> ?: return emptyList()
        val syscalls = ghostlock["syscalls"] as? Map<*, *> ?: return emptyList()
        return Syscalls.mapNotNull { name ->
            val branch = syscalls[name] as? Map<*, *> ?: return@mapNotNull null
            name to carriersOf(branch)
        }
    }

    /** The resolved device's physical pair (after [PerDevicePhys.resolveFor]). */
    fun physOf(document: Map<String, Any?>): Pair<Long?, Long?> {
        val devices = document["devices"] as? Map<*, *> ?: return null to null
        val entry = devices.values.firstOrNull() as? Map<*, *> ?: return null to null
        val phys = entry["phys"] as? Map<*, *> ?: return null to null
        return number(phys["load"]) to number(phys["offset"])
    }

    fun anchorOf(document: Map<String, Any?>): Triple<Long?, Long?, Long?>? {
        val anchor = (document[GhostlockKey] as? Map<*, *>)?.get("anchor") as? Map<*, *>
            ?: return null
        return Triple(
            number(anchor["image"]),
            number(anchor["bytes"]),
            number(anchor["stride"]),
        )
    }

    /** The anchor's W1 scratch (image offset); null when the anchor is absent
     * or its scratch is unset (a page-W1 placement). */
    fun anchorScratchOf(document: Map<String, Any?>): Long? =
        ((document[GhostlockKey] as? Map<*, *>)?.get("anchor") as? Map<*, *>)
            ?.let { number(it["scratch"]) }

    private fun number(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        is Short -> value.toLong()
        is Byte -> value.toLong()
        is Number -> value.toDouble().takeIf { it == Math.floor(it) }?.toLong()
        is String -> {
            val text = value.trim()
            if (text.startsWith("0x", ignoreCase = true)) text.substring(2).toLongOrNull(16)
            else text.toLongOrNull()
        }
        else -> null
    }

    private fun unsigned(value: Any?): ULong? = when (value) {
        is Number -> value.toDouble().takeIf { it == Math.floor(it) && it >= 0.0 }?.toULong()
        is String -> {
            val text = value.trim()
            if (text.startsWith("0x", ignoreCase = true)) text.substring(2).toULongOrNull(16)
            else text.toULongOrNull()
        }
        else -> null
    }
}
