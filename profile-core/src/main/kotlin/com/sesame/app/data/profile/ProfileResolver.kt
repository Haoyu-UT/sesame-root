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

}
