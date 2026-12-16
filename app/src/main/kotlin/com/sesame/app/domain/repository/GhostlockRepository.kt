package com.sesame.app.domain.repository

import com.sesame.app.domain.model.AppListPermissionState
import com.sesame.app.domain.model.CrashEvidenceInfo
import com.sesame.app.domain.model.DebugSettings
import com.sesame.app.domain.model.HandoffResolution
import com.sesame.app.domain.model.ImportedEvidence
import com.sesame.app.domain.model.KernelSnapshot
import com.sesame.app.domain.model.MeasuredKernelInfo
import com.sesame.app.domain.model.MeasurementMergeRow
import com.sesame.app.domain.model.ParseResult
import com.sesame.app.domain.model.PreflightResult
import com.sesame.app.domain.model.ProfileConfig
import com.sesame.app.domain.model.ProfileImportResult
import com.sesame.app.domain.model.ProfileDiffRow
import com.sesame.app.domain.model.RunLogEntry
import com.sesame.app.domain.model.RootManagerCandidate
import com.sesame.app.domain.model.ShizukuStatus
import com.sesame.app.domain.model.StrideProbeOutcome
import com.sesame.app.domain.model.VrKoMode

/**
 * The native UMH stage's post-W1 carrier-node request. The engine has already
 * enumerated /dev (SELinux is permissive then) and passes its automatic pair
 * as the preselect hint; [respond] takes the two chosen paths, or null to keep
 * the automatic pair. It may be called from a background thread and must
 * return immediately (the response arrives asynchronously).
 */
fun interface CarrierSelectionHandler {
    fun onRequest(auto: List<String>, respond: (List<String>?) -> Unit)
}

interface GhostlockRepository {
    suspend fun snapshot(): KernelSnapshot

    fun setSafeModeEnabled(enabled: Boolean)

    /** Debug/test: run the DirtyFrag viability probe and return a one-line report. */
    suspend fun probeDirtyfrag(): String = "probe=NotRun (unsupported)"

    /** Debug/test: run the DirtyFrag ROM preflight and return a one-line report. */
    suspend fun preflightDirtyfrag(): String = "preflight=NotRun (unsupported)"

    /** The user's vr.ko task-tag-clear choice (Auto recommends; On/Off are final). */
    fun setVrKoTagClear(mode: VrKoMode)

    /** The user's vr.ko SELinux-write-block choice (Auto recommends; On/Off are final). */
    fun setVrKoSelinuxBlock(mode: VrKoMode)

    fun setShizukuEnabled(enabled: Boolean)

    /**
     * KernelSU-family managers found by the shared ksud scanner (executable-
     * shaped ELFs, late-load tokens, and the `late-load --help` interface
     * probe). Blocking: call from IO.
     */
    suspend fun managerCandidates(): List<RootManagerCandidate>

    /** The user's root-manager choice (package name); null means Auto. */
    fun selectedManagerPackage(): String?

    /**
     * The OEM app-list permission (`com.android.permission.GET_INSTALLED_APPS`,
     * TAF 108-2022): whether the OS defines it and whether this app holds it.
     * Cheap; no scan, no exec. The startup prompt and the refusal dialog use
     * it, and it is independent of probe-first detection.
     */
    fun appListPermission(): AppListPermissionState

    fun setSelectedManagerPackage(packageName: String?)

    suspend fun parseSource(
        input: String,
        xblPath: String? = null,
        uefiPath: String? = null,
        /** vendor_boot.img (MediaTek only); derives the physical load from
         * its header and the DRAM base from its embedded DTB /memory. */
        vendorBootPath: String? = null,
        /** dtbo.img (MediaTek only): the DTB fallback when vendor_boot carries
         * no usable /memory (`dtb_size = 0` or no root memory node). */
        dtboPath: String? = null,
        /** Selects one route explicitly; null lets the extractor decide and
         * returns [ParseResult.Ambiguous] when more than one is Feasible. */
        route: String? = null,
        onLog: (String) -> Unit = {},
    ): ParseResult

    /**
     * Run the unprivileged mm_struct leak probe for an in-memory generated
     * document. Called only when [release] is the running kernel, so the result
     * is either the evidence table or a failure — never "skipped"; the caller
     * must not fall through to the save step on a failure.
     */
    suspend fun probeStride(
        release: String,
        documentText: String,
        onLog: (String) -> Unit = {},
    ): StrideProbeOutcome

    /**
     * Records a generation probe's stride as the measured `kernel.heap.stride`
     * fact. The root phase's `/proc/slabinfo` measurement is ground truth and
     * is never replaced by a probe. The document is not touched: the run's
     * measured overlay applies the fact. Returns false when nothing was
     * written (a root measurement exists, or the size is implausible).
     */
    suspend fun recordGenerationStride(release: String, value: Int, evidence: String): Boolean

    /**
     * Applies the user's lock-source choice to an in-memory generated document:
     * `keepAnchor = false` removes the `lock_anchor_*` triple (page mode) and
     * returns the rendered text; `true` returns the text unchanged.
     */
    fun applyLockSourceToDocument(
        documentText: String,
        keepAnchor: Boolean,
    ): String?

    /**
     * Writes the generation flow's chosen slab stride into an in-memory
     * generated document (`kernel.heap.stride`) so the exported profile
     * carries it. The measured database keeps the probe as weaker evidence; a
     * root `/proc/slabinfo` measurement still overrides the document at run
     * time. Null when the document cannot be rewritten.
     */
    fun materializeStride(documentText: String, value: Int): String?

    /**
     * True when the document's ladder needs W1 (GhostLock or DirtyFrag), so
     * its spray is sized by the stride and a null stride is not importable.
     * Module-only and timer-only documents do not spray.
     */
    fun documentRequiresStride(documentText: String): Boolean

    /* ---- profile sources (import-copy storage model) ---- */

    /** True when the app-private imported copy exists (the external selection). */
    fun importedProfileExists(): Boolean

    /**
     * Imports the SD-card document [uri] for the running kernel into the
     * app-private copy. Null when it cannot be read or carries no entry for
     * this release; the previous copy is then untouched.
     */
    suspend fun selectExternalProfile(uri: String): ProfileImportResult

    /** Drops the external selection; the bundle (or builtin) applies again. */
    suspend fun clearExternalProfile(): ProfileConfig

    /** Renders the active source as the HOCON an export writes, lineage included. */
    fun liveProfileDocument(): String?

    /** Writes an exported profile into the document the user picked. */
    suspend fun writeProfileDocument(uri: String, text: String): Boolean

    /* ---- editing session: in-memory, export-only ---- */

    /** Opens an isolated editing session on the active source. */
    suspend fun beginEditSession(): ProfileConfig?

    /** Controller of the open editing session, null when none is open. */
    fun editSessionController(): ProfileConfigController?

    /** Label of the source the session started from; null when none. */
    fun editSessionTarget(): String?

    /** Release the editing session targets. */
    fun editSessionRelease(): String?

    /** Renders the session's result; the caller writes it through SAF. */
    fun editSessionDocument(): String?

    /** Fields where the session result differs from the bundle. */
    fun editSessionDiff(): List<ProfileDiffRow>

    /** Moves the session's base to the bundle while keeping its edits. */
    suspend fun rebaseEditSession(): ProfileConfig?

    fun endEditSession()

    /* ---- measured database ---- */

    /** Per-kernel measured facts, read-only; never a precedence layer. */
    suspend fun measurements(): List<MeasuredKernelInfo>

    /** Facts that would change the active profile for the running kernel. */
    suspend fun measurementMergeDiff(): List<MeasurementMergeRow>

    /** The active profile with every measured fact applied, ready to export. */
    fun mergedProfileDocument(): String?

    /**
     * The canonical backend document for the timer tool (CVE-2026-98260), or
     * null when the resolved profile carries no `timer` block. That null
     * is the timer entry's applicability fact.
     */
    fun timerProfileDocument(): String?

    /**
     * Delivers the timer tool over Shizuku and runs its safe `probe` mode
     * (release/document validation, no root, no reboot risk). Returns the
     * tool's exit code.
     */
    suspend fun runTimerProbe(onLog: (String) -> Unit): Int

    /**
     * Runs the timer route's way-2 tool (`fake`) over Shizuku. Refuses a
     * same-boot retry after any attempt that reached the tool (see
     * `TimerBootContract`). Returns the tool verdict, or -2 when the run never
     * started.
     */
    suspend fun runTimerRoute(plan: HandoffResolution, onLog: (String) -> Unit): Int

    /** False when a timer attempt already ran on this boot; a reboot is required. */
    fun timerRunAllowed(): Boolean

    /**
     * The live Shizuku status, independent of the native run's toggle. The
     * timer route gates on it because Shizuku is its only delivery path: the
     * snapshot reports `NOT_REQUIRED` while the toggle is off, which must not
     * read as "no Shizuku needed" for the timer.
     */
    fun shizukuShellStatus(): ShizukuStatus

    /** Single authority for loading, editing and exporting profile config. */
    fun profileController(): ProfileConfigController

    suspend fun readDocument(uri: String): String

    suspend fun cacheDocument(uri: String, fileName: String): String

    suspend fun debugSettings(): DebugSettings

    fun setDebugKernelLogEnabled(enabled: Boolean)

    /** Runs retained on the device, newest first, an unfinished one ahead of the rest. */
    suspend fun listRunLogs(): List<RunLogEntry>

    /** The stored log text of one retained run; null when it cannot be read. */
    suspend fun readRunLog(stamp: String): String?

    /** Streams one retained run into a document the user picked; false if it failed. */
    suspend fun exportRunLog(stamp: String, documentUri: String): Boolean

    suspend fun clearRunLogs()

    /**
     * Marks every run still recorded as running when the app starts: it was
     * killed with the device. Returns how many. See `RunLogStore`.
     */
    suspend fun markInterruptedRunLogs(): Int

    /**
     * Best-effort last-crash evidence for the running boot: the shell-visible
     * pstore and boot facts, stored under `last-crash/`. A device with no
     * shell still gets a bare capture that says so. Null only when the store
     * itself cannot be written.
     */
    suspend fun collectCrashEvidence(): CrashEvidenceInfo?

    /**
     * User-initiated capture: requests the Shizuku permission when that is all
     * that stands between the app and a shell, then collects. The export flow
     * calls this; the start-up capture stays silent.
     */
    suspend fun collectCrashEvidenceWithShizuku(): CrashEvidenceInfo?

    /** Whether the Shizuku manager app is installed (drives the export hint). */
    fun shizukuInstalled(): Boolean

    /** The crash collector's Shizuku view (accepts a root-run server); run gating is unchanged. */
    fun crashShellStatus(): ShizukuStatus

    /**
     * Generates a fresh system bug report through the shell (Shizuku or root)
     * and returns it reduced. The on-device route for ROMs whose Developer
     * options has no “Take bug report” entry, and for users with no computer.
     * Null when no shell is available or the generation failed.
     */
    suspend fun generateBugreport(): ImportedEvidence?

    /** The newest automatic capture on disk, without touching the device. */
    suspend fun latestCrashEvidence(): CrashEvidenceInfo?

    /**
     * Reduces a user-supplied bugreport zip in memory for the current export
     * session. Nothing is written to app storage; the original zip stays in
     * the system's bugreports folder.
     */
    suspend fun importBugreport(uri: String): ImportedEvidence?

    /**
     * Saves every retained run, every automatic crash capture, and the
     * session's in-memory import (when present) as one bundle.
     */
    suspend fun exportReportBundle(
        documentUri: String,
        pendingImport: ImportedEvidence?,
    ): Boolean

    /** One-time migration: drop imports stored by earlier builds. */
    suspend fun clearStoredImports()

    /** Suggested file name for [exportReportBundle]. */
    fun reportBundleName(): String

    suspend fun runExploit(
        config: ProfileConfig,
        plan: HandoffResolution,
        onLog: (String) -> Unit,
        onCarrierRequest: CarrierSelectionHandler? = null,
    ): Int

    suspend fun runExploitWithShizuku(
        config: ProfileConfig,
        plan: HandoffResolution,
        onLog: (String) -> Unit,
        onCarrierRequest: CarrierSelectionHandler? = null,
    ): Int

    /**
     * Run-start pre-flight (class 1 of the 2026-11-07 exit audit): anchor slot
     * state and the root-manager handoff resolution. Returns the first blocking
     * failure, or [PreflightResult.Passed] with the plan every route consumes.
     * App-side only; the native keeps its own refusals — including the CPU
     * pair — as the authority.
     */
    suspend fun preflight(useShizuku: Boolean): PreflightResult

    /**
     * The step left `in_progress` by the previous run (usually a kernel panic),
     * or null when the last run completed/failed cleanly. `w3*` means Shizuku
     * (shell uid, no seccomp) can skip that stage.
     */
    suspend fun lastRunStuckStep(): String?

    fun requestShizukuPermission()

    fun setShizukuStatusListener(listener: (() -> Unit)?)

    fun close()
}
