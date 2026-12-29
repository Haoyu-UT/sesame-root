package com.sesame.app.data

import android.os.Build
import com.sesame.app.data.profile.ProfileVerification
import com.sesame.app.domain.model.socFamilyOf
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * The app-side front end of the extractor's run cut and stamp:
 * `ghostlock-extract --cut-run` turns a resolved v4 document + the caller's
 * answers into the run-contract document (run.json), and `--stamp-run` writes
 * the runner-filled context (work, status_record, staged handoff targets)
 * into it. One producer for the GUI and the CLI; the run path no longer
 * renders a transport document in Kotlin.
 */
internal object RunDocumentCutter {
    /** Canonical `handoff.options` JSON for a P3 toggle; null when disabled. */
    fun handoffOptionsJson(cleanLateLoad: Boolean): String? =
        if (cleanLateLoad) "{\"clean_late_load\":true}" else null

    internal fun handoffOptionsCommandArgs(options: Options): List<String> {
        val json = options.handoffOptionsOverrideJson ?: handoffOptionsJson(options.cleanLateLoad)
        return if (json.isNullOrEmpty()) emptyList() else listOf("--handoff-options", json)
    }

    data class Work(
        val dir: String,
        val debug: String? = null,
        val ksuLog: String? = null,
        val runDir: String? = null,
        val tuning: String? = null,
        val guardAssets: String? = null,
    )

    data class Options(
        val mode: String,
        val endgame: String = "handoff",
        val route: String? = null,
        val carrier: String? = null,
        val lockSource: String? = null,
        val safeMode: Boolean = false,
        val cleanLateLoad: Boolean = false,
        val handoffOptionsOverrideJson: String? = null,
        val stagePlan: String? = null,
        val stageVariant: String = "full",
        val statusRecord: Boolean = false,
        val work: Work? = null,
        val handoffTargetsFile: String? = null,
        val release: String? = System.getProperty("os.version", "").orEmpty().ifEmpty { null },
        /** Empty/unknown falls back to the extractor's own getprop detection
         * (the Shizuku service process may not read SystemProperties). */
        val deviceCandidates: List<String> = deviceCandidates(),
        val socFamily: String? = socFamily().takeIf { it != "unknown" },
        /** vivo/iQOO phone: guard-neutralising routes require kptr_restrict. */
        val vivo: Boolean = DeviceIdentity.isVivo(),
    )

    /** Cut a resolved v4 document (canonical JSON) into a run document. */
    fun cut(documentJson: String, options: Options, outFile: File): String {
        val command = mutableListOf(
            ProfileVerification.binaryPath(),
            "--cut-run",
            "-",
            "--mode",
            options.mode,
            "--endgame",
            options.endgame,
            "--stage-variant",
            options.stageVariant,
        )
        options.route?.let { command += listOf("--route", it) }
        options.carrier?.let { command += listOf("--carrier", it) }
        options.lockSource?.let { command += listOf("--lock-source", it) }
        if (options.safeMode) command += "--safe-mode"
        command += handoffOptionsCommandArgs(options)
        options.stagePlan?.let { command += listOf("--stage-plan", it) }
        if (options.statusRecord) command += "--status-record"
        options.handoffTargetsFile?.let { command += listOf("--handoff-targets-file", it) }
        addDeviceArgs(command, options.release, options.deviceCandidates, options.socFamily)
        if (options.vivo) command += "--vivo"
        options.work?.let { addWorkArgs(command, it) }
        command += listOf("--out", outFile.absolutePath)
        run(command, documentJson)
        return outFile.readText()
    }

    /** Stamp the runner context into an existing run document (in place). */
    fun stamp(
        runFile: File,
        work: Work?,
        statusRecord: Boolean,
        handoffTargetsFile: String?,
        outFile: File = runFile,
    ) {
        val command = mutableListOf(
            ProfileVerification.binaryPath(),
            "--stamp-run",
            runFile.absolutePath,
        )
        work?.let { addWorkArgs(command, it) }
        if (statusRecord) command += "--status-record"
        handoffTargetsFile?.let { command += listOf("--handoff-targets-file", it) }
        command += listOf("--out", outFile.absolutePath)
        run(command, null)
    }

    private fun addWorkArgs(command: MutableList<String>, work: Work) {
        command += listOf("--run-work-dir", work.dir)
        work.debug?.let { command += listOf("--run-debug-dir", it) }
        work.ksuLog?.let { command += listOf("--run-ksu-log", it) }
        work.runDir?.let { command += listOf("--run-output-dir", it) }
        work.tuning?.let { command += listOf("--run-tuning", it) }
        work.guardAssets?.let { command += listOf("--guard-assets", it) }
    }

    private fun addDeviceArgs(
        command: MutableList<String>,
        release: String?,
        devices: List<String>,
        socFamily: String?,
    ) {
        release?.takeIf { it.isNotBlank() }?.let { command += listOf("--release", it) }
        devices.firstOrNull()?.let { first ->
            command += listOf("--device", first)
            for (alias in devices.drop(1)) command += listOf("--device-alias", alias)
        }
        socFamily?.takeIf { it.isNotBlank() }?.let { command += listOf("--soc-family", it) }
    }

    private fun deviceCandidates(): List<String> {
        val aliases = DeviceIdentity.aliases()
        if (aliases.isEmpty()) return emptyList()
        return DeviceIdentity.candidates(Build.DEVICE, aliases)
    }

    private fun socFamily(): String =
        socFamilyOf(DeviceIdentity.socName(), DeviceIdentity.systemProperty("ro.board.platform"))

    private fun run(command: List<String>, stdin: String?) {
        val process = ProcessBuilder(command).start()
        if (stdin != null) {
            process.outputStream.use { it.write(stdin.toByteArray(StandardCharsets.UTF_8)) }
        } else {
            runCatching { process.outputStream.close() }
        }
        process.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
        val stderr = process.errorStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
        val exit = process.waitFor()
        if (exit != 0) {
            error("extractor ${command.getOrNull(1) ?: ""} failed (exit $exit): ${stderr.trim()}")
        }
    }
}
