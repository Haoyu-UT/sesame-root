package com.sesame.app.data.profile

/**
 * The module chain's pair manifest (`module`).
 *
 * The chain is bundle-only: a bundled profile and the hand-built `.ko` it
 * names were validated together, so the profile is the only declaration of
 * that pair; there is no separate asset index. The document's ladder derives
 * `module` from this block (it and `syscalls` are mutually exclusive) —
 * [ProfileResolver.validateMerged] refuses a block without the matching
 * `ghostlock` shape.
 *
 * The block names the code and states the per-image numbers the loader will
 * compare. [ModuleConfig.asset] and [ModuleConfig.assetSha256] bind the
 * canonical artifact; [ModuleConfig.crcs] holds the target Image's values for
 * the module's imported symbols (`__versions` entries), keyed by symbol name.
 * The app cannot read the running kernel's ABI, so these values are
 * Image-derived at generation time or fixed by a gated, bundled pair — they are
 * numbers, not claims: the loader is the enforcer, and a wrong value is a clean
 * `ENOEXEC`, not a load. `module_layout` is the one entry that is a layout
 * proof, and it must always be the target's own value; a bundled pair whose
 * value differs from the asset's build-time entry is licensed only by a
 * recorded gate (see docs/analysis/module-single-asset-plan.md).
 */
data class ModuleConfig(
    val asset: String,
    val assetSha256: String,
    /** Symbol name -> CRC: the values the loader compares. */
    val crcs: Map<String, Long>,
    /** Empty = the app's built-in ordered probe list. */
    val vendorFiles: List<String>,
)

/**
 * Typed parser for the module chain's pair manifest (`module`).
 *
 * The block's validation rules live in the unified extractor verifier
 * (`ghostlock-extract --verify-profile`): [parse] and [validate] wrap the
 * block in a minimal document and return the verifier's `ghostlock.module*`
 * errors. This object only decodes a valid block into [ModuleConfig]; there is
 * no Kotlin copy of the rules.
 */
object ModuleBlock {
    const val BLOCK_KEY = "module"
    /** The block's path inside the document. */
    const val BLOCK_PATH = "ghostlock.module"

    /** A numeric field: a JSON number or a `"0x..."` / decimal string. */
    private fun asLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        is Short -> value.toLong()
        is Byte -> value.toLong()
        is Number -> value.toDouble().takeIf { it == Math.floor(it) }?.toLong()
        is String -> {
            val text = value.trim()
            if (text.startsWith("0x", ignoreCase = true)) {
                text.substring(2).toLongOrNull(16)
            } else {
                text.toLongOrNull()
            }
        }
        else -> null
    }

    /** A release line that matches the block's asset when the caller has none. */
    private fun syntheticRelease(block: Map<*, *>): String {
        val asset = (block["asset"] as? String)?.trim().orEmpty()
        val match = Regex("^modules/(\\d+)\\.(\\d+)[.-]").find(asset)
        return if (match != null) {
            "${match.groupValues[1]}.${match.groupValues[2]}.0"
        } else {
            "0.0.0"
        }
    }

    /** Validate the block; returns the parsed pair plus the verifier's errors. */
    fun parse(value: Any?, release: String? = null): Pair<ModuleConfig?, List<ConfigError>> {
        if (value == null) return null to emptyList()
        val block = value as? Map<*, *>
        val wrapperRelease = release ?: block?.let(::syntheticRelease) ?: "0.0.0"
        val document = com.sesame.app.data.valueMapOf(
            "schema_version" to ProfileResolver.ProfileSchemaVersion.toLong(),
            "release" to wrapperRelease,
            "devices" to null,
            "kernel" to com.sesame.app.data.valueMapOf(
                "image_base" to null,
                "symbols" to null,
                "struct" to null,
                "heap" to null,
                "dirtyfrag" to null,
                "kdp" to false,
            ),
            "ghostlock" to com.sesame.app.data.valueMapOf(
                "syscall" to null,
                "carrier" to null,
                "anchor" to null,
                "syscalls" to null,
                "module" to value,
                "execution" to null,
            ),
            "timer" to null,
        )
        val errors = ProfileVerification.verify(document).errors
            .filter { it.fieldPath.startsWith(BLOCK_PATH) }
        if (errors.isNotEmpty() || block == null) return null to errors
        val asset = (block["asset"] as? String)?.trim() ?: return null to errors
        val sha = (block["sha256"] as? String)?.trim()?.lowercase() ?: return null to errors
        val crcs = LinkedHashMap<String, Long>()
        (block["crcs"] as? Map<*, *>)?.forEach { (key, value) ->
            val name = key as? String ?: return@forEach
            val crc = asLong(value) ?: return@forEach
            crcs[name] = crc
        }
        val files = (block["vendor_files"] as? List<*>)?.mapNotNull { raw ->
            (raw as? String)?.trim()
        }.orEmpty()
        return ModuleConfig(asset, sha, crcs, files) to errors
    }

    /** The block's validation errors (empty when absent or valid). */
    fun validate(value: Any?): List<ConfigError> = parse(value).second
}
