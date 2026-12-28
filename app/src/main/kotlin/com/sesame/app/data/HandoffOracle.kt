package com.sesame.app.data

import android.content.Context
import com.sesame.app.data.profile.ProfileVerification
import com.sesame.app.domain.model.HandoffResolution
import com.sesame.app.domain.model.HandoffState
import com.sesame.app.domain.model.HandoffVerdict
import com.sesame.app.domain.model.RootManager

/**
 * The handoff resolver's app-side front end: renders the package manifest
 * ([ManagerScanner.scan]) and runs the shared rule core
 * (`ghostlock-extract --resolve-handoff`, shipped as `libextract.so`),
 * mapping its report back onto the [HandoffResolution] model. The rules live
 * in the extractor (`tools/extract_rs/src/handoff.rs`), shared with the CLI;
 * no copy remains here.
 */
internal object HandoffOracle {
    /** The device KMI the resolver derived (uname, then vermagic). */
    data class CurrentKmi(
        val value: String?,
        val source: String,
        val failure: String?,
    )

    /** One resolution run's answer. */
    data class Result(
        val resolution: HandoffResolution,
        val currentKmi: CurrentKmi,
    )

    /** One scan's answer: the resolution, its KMI and the visibility audit. */
    data class Scan(
        val resolution: HandoffResolution,
        val currentKmi: CurrentKmi,
        val visibility: ManagerScanner.VisibilityAudit,
    )

    /** Scan the installed packages and resolve the handoff plan. */
    fun scan(context: Context, release: String, storedChoice: String?): Scan {
        val manifest = ManagerScanner.scan(context, release, storedChoice)
        val result = resolveManifest(manifest.manifest)
        return Scan(result.resolution, result.currentKmi, manifest.visibility)
    }

    /** Resolve one manifest (no prompt; a stored choice only reorders). */
    internal fun resolveManifest(manifestJson: String): Result {
        val command = listOf(
            ProfileVerification.binaryPath(),
            "--resolve-handoff",
            "-",
            "--no-prompt",
        )
        val process = ProcessBuilder(command).start()
        process.outputStream.use { stream ->
            stream.write(manifestJson.toByteArray(Charsets.UTF_8))
        }
        val stdout = process.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val stderr = process.errorStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val exit = process.waitFor()
        if (exit != 0) {
            error("handoff resolver failed (exit $exit): ${stderr.trim()}")
        }
        val report = HoconSupport.parseValue(stdout).asValueMap()
            ?: error("handoff resolver returned no JSON report: ${stderr.trim()}")
        return parseReport(report)
    }

    internal fun parseReport(report: Map<String, Any?>): Result {
        val kmiRow = report["current_kmi"].asValueMap()
        val currentKmi = CurrentKmi(
            value = kmiRow?.get("value") as? String,
            source = kmiRow?.get("source") as? String ?: "none",
            failure = kmiRow?.get("failure") as? String,
        )
        val verdictRows = report["verdicts"].asValueList().orEmpty().mapNotNull { raw ->
            val row = raw.asValueMap() ?: return@mapNotNull null
            val kind = row["kind"] as? String ?: return@mapNotNull null
            val packageName = row["package"] as? String ?: return@mapNotNull null
            val label = row["label"] as? String ?: packageName
            val path = row["path"] as? String
            val manager: RootManager = if (kind == "magisk") {
                RootManager.Magisk(
                    packageName = packageName,
                    label = label,
                    nativeLibDir = path,
                    apkPath = "",
                    missing = row["missing"].asValueList().orEmpty()
                        .mapNotNull { it as? String }.toSet(),
                )
            } else {
                RootManager.Ksu(
                    packageName = packageName,
                    label = label,
                    ksudPath = path.orEmpty(),
                    kmis = row["kmis"].asValueList().orEmpty().mapNotNull { it as? String },
                    suitable = row["suitable"] as? Boolean ?: false,
                )
            }
            val state = if (row["feasible"] as? Boolean == true) {
                HandoffState.FEASIBLE
            } else {
                HandoffState.INFEASIBLE
            }
            HandoffVerdict(
                manager = manager,
                state = state,
                reason = row["reason"] as? String ?: "",
                kmi = row["kmi"] as? String,
            )
        }
        val used = BooleanArray(verdictRows.size)
        val feasible = report["feasible"].asValueList().orEmpty().mapNotNull { raw ->
            val row = raw.asValueMap() ?: return@mapNotNull null
            val kind = row["kind"] as? String ?: return@mapNotNull null
            val packageName = row["package"] as? String ?: return@mapNotNull null
            val source = row["source"] as? String ?: ""
            val reason = row["reason"] as? String ?: ""
            val index = verdictRows.indices.firstOrNull { i ->
                if (used[i]) return@firstOrNull false
                val verdict = verdictRows[i]
                val origin = when (val manager = verdict.manager) {
                    is RootManager.Ksu -> manager.ksudPath
                    is RootManager.Magisk -> manager.nativeLibDir.orEmpty()
                }
                verdict.manager.kind.wire == kind &&
                    verdict.manager.packageName == packageName &&
                    origin == source &&
                    verdict.reason == reason
            } ?: return@mapNotNull null
            used[index] = true
            HandoffVerdict(
                manager = verdictRows[index].manager,
                state = HandoffState.FEASIBLE,
                reason = reason,
                kmi = row["kmi"] as? String,
            )
        }
        return Result(HandoffResolution(verdictRows, feasible), currentKmi)
    }
}
