package com.sesame.app.domain.model

/**
 * Why the run-start pre-flight refused to start the native.
 *
 * Only failures the app can decide from its own state belong here (class 1 of
 * the 2026-11-07 exit audit): they are checked before the log sheet opens, so
 * no run-store entry and no native process are created. Post-run patterns
 * (dirty race, chain failures, signals) are a separate mapping.
 */
enum class PreflightFailure {
    /** The anchor state file is absent/unreadable and the install postdates the boot. */
    ANCHOR_STATE_UNCONFIRMED,

    /** Every anchor slot this boot is spent; another attempt would walk live .bss. */
    ANCHOR_BUDGET_SPENT,

    /** The state file's slot grid is not this profile's grid (or its count is invalid). */
    ANCHOR_GRID_MISMATCH,

    /** No late-load-capable KernelSU-family manager is installed. */
    NO_ROOT_MANAGER,

    /**
     * No manager was found and the system may be hiding the installed-app
     * list from this app (the OEM app-list permission is not granted, or
     * package visibility filters the enumeration). The dialog says so and
     * offers the grant when the permission exists.
     */
    APP_LIST_RESTRICTED,

    /**
     * The profile carries `ghostlock.umh.slide_leak` (the KDP runtime-slide
     * leak), which needs the shell domain's tracefs; the run was started in
     * direct mode or without Shizuku READY.
     */
    SHIZUKU_REQUIRED,

    /**
     * The shell-uid Shizuku UserService is reachable but the target ROM denies
     * the tracefs reads/writes the runtime-slide leak needs.
     */
    TRACEFS_DENIED,

    /**
     * The profile uses a route that runs vivo hooks_defend neutralisation
     * (timer or GhostLock), the guard is present, kptr_restrict is (or may be)
     * 2, and the profile lacks the optional `kernel.symbols.kptr_restrict`
     * offset needed to clear it before the BPF/BTF neutraliser's symbol lookup.
     */
    KPTR_RESTRICT_SYMBOL_MISSING,
}

/**
 * The run-start decision for a profile that carries the KDP runtime-slide
 * leak (`ghostlock.umh.slide_leak`): the leak reads tracefs from the shell
 * domain, so it needs Shizuku READY and a clean tracefs probe. Profiles
 * without the leak keep their existing direct/Shizuku selection.
 */
fun slideLeakPreflightFailure(
    needsSlideLeak: Boolean,
    useShizuku: Boolean,
    shizukuStatus: ShizukuStatus,
    tracefsProbe: String?,
): PreflightFailure? = when {
    !needsSlideLeak -> null
    !useShizuku || shizukuStatus != ShizukuStatus.READY ->
        PreflightFailure.SHIZUKU_REQUIRED
    tracefsProbe != "ok" -> PreflightFailure.TRACEFS_DENIED
    else -> null
}

/** Runtime facts the shell-domain pre-flight probe reports for vivo guard
 * neutralisation: whether `hooks_defend` is loaded and the current
 * `kptr_restrict` value (null when unreadable). */
data class GuardRuntimeProbe(
    val guardPresent: Boolean?,
    val kptrRestrict: Int?,
)

/** Parse the one-line `probeGuardRuntime()` answer:
 *  `guard=present|absent|unknown kptr_restrict=<n>|unreadable`. */
fun parseGuardRuntimeProbe(raw: String): GuardRuntimeProbe {
    var guard: Boolean? = null
    var kptr: Int? = null
    raw.trim().split(Regex("\\s+")).forEach { token ->
        when {
            token == "guard=present" -> guard = true
            token == "guard=absent" -> guard = false
            token.startsWith("kptr_restrict=") -> {
                kptr = token.substringAfter("kptr_restrict=").toIntOrNull()
            }
        }
    }
    return GuardRuntimeProbe(guard, kptr)
}

/** Decide whether a route that runs guard neutralisation (timer or GhostLock)
 *  must be refused before starting because the active profile lacks the
 *  optional kptr_restrict symbol and the runtime is a guard+kptr=2
 *  environment. Unknown probe components do not block. */
fun kptrRestrictPreflightFailure(
    guardRouteSelected: Boolean,
    hasKptrRestrictSymbol: Boolean,
    probe: GuardRuntimeProbe?,
): PreflightFailure? {
    if (!guardRouteSelected || hasKptrRestrictSymbol) return null
    val p = probe ?: return null
    if (p.guardPresent != true) return null
    val k = p.kptrRestrict
    return if (k == null || k >= 2) PreflightFailure.KPTR_RESTRICT_SYMBOL_MISSING else null
}

/**
 * The OEM app-list permission's support and grant state (TAF 108-2022,
 * `com.android.permission.GET_INSTALLED_APPS`). [supported] is the OS listing
 * the permission; [granted] is the per-app runtime grant. The app asks
 * whenever the OS lists it and the grant is off — probe-first detection does
 * not suppress the ask (manager-detection-visibility-plan §4.3).
 */
data class AppListPermissionState(
    val supported: Boolean,
    val definingPackage: String?,
    val granted: Boolean,
) {
    val canAsk: Boolean get() = supported && !granted
}

sealed interface PreflightResult {
    /**
     * The run may start. [plan] is the handoff resolution the run consumes —
     * returned rather than stashed, so a plan cannot outlive its pre-flight.
     * [appList] is the one-line visibility audit for the run log.
     */
    data class Passed(
        val plan: HandoffResolution,
        val appList: String? = null,
    ) : PreflightResult

    /**
     * [reasons] carries the derived family lines (for the no-manager refusal)
     * so the dialog can name both families and why each was rejected.
     */
    data class Blocked(
        val failure: PreflightFailure,
        val reasons: List<String> = emptyList(),
    ) : PreflightResult
}
