package com.sesame.app.domain.model

/**
 * The extractor's interactive JSON-lines protocol (`--interactive
 * --interactive-protocol json`): the backend emits one `ask` frame per
 * decision it needs and one `result` frame when the session ends; the app
 * answers each ask on stdin. The backend owns the whole generation pass loop
 * (sidecar re-runs, lock plan, stride probe, validation, output write); the
 * UI is only the frontend that translates these questions.
 */
sealed interface ExtractFrame {
    data class Ask(val question: ExtractQuestion) : ExtractFrame

    data class Result(
        val exit: Int,
        val documentPath: String?,
        val error: String?,
    ) : ExtractFrame
}

enum class ExtractRegionGrade { SAFE, REVIEW, UNSAFE }

data class ExtractAnchor(
    val image: Long,
    val bytes: Long,
    val stride: Long,
)

data class ExtractPlanOption(
    /** Stable protocol id (`plan:<index>`). */
    val id: String,
    /** Technical label: anchor region plus the scratch region when it differs. */
    val label: String,
    val anchorName: String?,
    val scratchSource: String?,
    val conditioned: Boolean,
    val grade: ExtractRegionGrade,
    val anchor: ExtractAnchor?,
    val scratch: Long?,
)

/** The KernelSnitch evidence table carried by a [ExtractQuestion.Stride]. */
data class ExtractProbe(
    val candidates: List<StrideCandidateOption>,
    val rounds: Int,
    val samples: Int,
    val gcd: Long,
    val decided: Boolean,
)

sealed interface ExtractQuestion {
    val id: Long

    /** Supply a sidecar image or skip it. [role]: required/recommended;
     *  [reason]: cmdline/phys_pair/calibration; [skipOutcome]: timer_omitted/
     *  timer_only/no_profile/default_phys. */
    data class Sidecar(
        override val id: Long,
        val image: String,
        val role: String,
        val reason: String,
        val skipOutcome: String,
    ) : ExtractQuestion

    /** Choose the shared lock plan. When [pageOffered] is true the frontend
     *  offers the page choice first (choice id `page`) before [options]. */
    data class LockPlan(
        override val id: Long,
        val pageOffered: Boolean,
        val options: List<ExtractPlanOption>,
    ) : ExtractQuestion

    data class LockSource(
        override val id: Long,
        val anchorName: String?,
        val anchor: ExtractAnchor?,
        val anchorGrade: ExtractRegionGrade,
    ) : ExtractQuestion

    /** The device codename (`devices.<codename>.phys`); skip = device-less. */
    data class Device(override val id: Long) : ExtractQuestion

    data class SocFamily(
        override val id: Long,
        val options: List<String>,
    ) : ExtractQuestion

    /** The slab stride (`value` in [min]..[max]) or skip. [rootMeasured] and
     *  [probe] are absent when the backend could not measure. */
    data class Stride(
        override val id: Long,
        val release: String,
        val min: Long,
        val max: Long,
        val rootMeasured: Int?,
        val probe: ExtractProbe?,
    ) : ExtractQuestion
}

sealed interface ExtractAnswer {
    data object Skip : ExtractAnswer
    data class Attach(val path: String) : ExtractAnswer
    data class Pick(val choice: String) : ExtractAnswer
    data class Value(val value: Long) : ExtractAnswer
    data class Text(val text: String) : ExtractAnswer
}

/** How one interactive generation session ended. */
sealed interface GenerationResult {
    data class Success(
        val documentText: String,
        val releases: List<String>,
        val documentName: String,
    ) : GenerationResult

    data class Failed(
        val exit: Int,
        val reason: String?,
    ) : GenerationResult
}
