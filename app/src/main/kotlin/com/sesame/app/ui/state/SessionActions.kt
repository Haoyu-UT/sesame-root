package com.sesame.app.ui.state

import com.sesame.app.domain.model.VrKoMode

/**
 * The narrow action surfaces the screens take. Each one names only the verbs
 * its screen uses; the view model adapts them onto its own methods.
 */
interface HomeActions {
    fun run()
    fun statusClick()
    fun chooseRoute()
    fun showDeviceInfo()
    fun openLastRunLog()
    fun exportReport()
    fun openAdvanced()
    fun openGeneration()
    fun selectProfileFile()
    fun openParameters()

    /** Drop a hand-picked builtin override and return to auto-match. */
    fun selectBuiltinAuto()

    /** Remove an unusable imported copy; the bundle (or nothing) applies next. */
    fun clearImport()
}

interface RunSettingsActions {
    fun safeModeChanged(enabled: Boolean)
    fun shizukuChanged(enabled: Boolean)
    fun openVrKo()
    fun close()
}

interface AdvancedActions {
    fun close()
    fun openRunSettings()
    fun openManagerPicker()
    fun openParameters()
    fun openMeasurements()
    fun openCarrierNodes()
    fun debugKernelLogChanged(enabled: Boolean)
    fun showAbout()
}

interface ParametersActions {
    fun close()
    fun openBuiltin()
    fun exportProfile()
    fun clearExternalProfile()
}

/**
 * The report flow's verbs, including the run log's own execution sheet: that
 * sheet is the run-log overlay, so its close, copy and manager-open travel
 * with the report surface rather than with a screen of their own.
 */
interface ReportActions {
    /** Open the report flow (a shell capture or kernel log skips to Export). */
    fun onOpenExportRunLog()
    fun onAddBugreport()
    fun onReportGenerateBugreport()
    fun onCopyBugreportCommand()
    fun onOpenDeveloperOptions()
    fun onOpenAboutPhone()
    fun onReportNext()
    fun onReportBack()
    fun onReportGoToImport()
    fun onReportAppend()
    fun onReportExportOnly()
    fun onReportRecheckDeveloper()
    fun onReportShare()
    fun onRunLogPickerDismiss()
    fun onClearRunLogs()
    fun onExportReportBundle()
    fun onBugreportPicked(uri: String?)

    /* The execution sheet's own verbs. */
    fun onCloseExecutionSheet()
    fun onCopyLogs()
    fun onOpenManager()
}

interface OverlayActions {
    fun onDialogItemSelected(index: Int)
    fun onDialogInputChange(value: String)
    fun onDialogConfirm(value: String)
    fun onDialogDismiss()
    fun onDialogExportLog()
    /* The route matrix's draft, applied on 保存. */
    fun onRouteMatrixSave(
        backend: String,
        syscall: String?,
        carrier: String?,
        dirtyFragOn: Boolean?,
        lockSource: String?,
    )
    fun onStrideOptionSelected(value: Int)
    fun onStrideUse()
    /* The UMH carrier-node picker (per-device, user-confirmed). */
    fun onCarrierNodeToggle(path: String)
    fun onCarrierNodesSave()
    fun onCarrierNodesDismiss()
}

interface GenerationActions {
    fun onOpenGeneration()
    fun onCloseGeneration()
    fun onSaveGeneratedProfile()
    fun onRestartGeneration()
    fun onParseOta()
    fun onParseImage()
}

interface BuiltinActions {
    fun onOpenBuiltinProfiles()
    fun onCloseBuiltinProfiles()
    fun onSelectBuiltinProfile(release: String?)
}

interface VrKoActions {
    fun tagClearChanged(mode: VrKoMode)
    fun selinuxBlockChanged(mode: VrKoMode)
    fun close()
}

interface MeasurementsActions {
    fun close()

    /** Open the merge preview: the measured facts → an exported profile. */
    fun openMerge()
}

interface MergePreviewActions {
    fun close()
    fun exportMerged()
}
