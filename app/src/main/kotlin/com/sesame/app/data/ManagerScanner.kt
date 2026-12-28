package com.sesame.app.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import com.sesame.app.data.profile.ProfileDocument
import com.sesame.app.domain.model.AppListPermissionState

/**
 * The manager-detection seam: everything the scanner reads from the platform,
 * so the filtered-enumeration states the OEM app-list permission produces can
 * be exercised in unit tests. Production is [AndroidPackageSource].
 */
internal interface PackageSource {
    fun selfPackage(): String
    fun packageInfo(packageName: String, flags: Int): PackageInfo?
    fun installedPackages(flags: Int): List<PackageInfo>
    fun permissionInfo(name: String, flags: Int): PermissionInfo?
    fun isGranted(permission: String): Boolean
    fun installerPackageName(packageName: String): String?
    fun label(applicationInfo: ApplicationInfo): String
}

private class AndroidPackageSource(private val context: Context) : PackageSource {
    private val pm = context.packageManager

    override fun selfPackage(): String = context.packageName

    override fun packageInfo(packageName: String, flags: Int): PackageInfo? =
        runCatching { pm.getPackageInfo(packageName, flags) }.getOrNull()

    override fun installedPackages(flags: Int): List<PackageInfo> =
        runCatching { pm.getInstalledPackages(flags) }.getOrDefault(emptyList())

    override fun permissionInfo(name: String, flags: Int): PermissionInfo? =
        runCatching { pm.getPermissionInfo(name, flags) }.getOrNull()

    override fun isGranted(permission: String): Boolean =
        context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    override fun installerPackageName(packageName: String): String? =
        runCatching { pm.getInstallerPackageName(packageName) }.getOrNull()

    override fun label(applicationInfo: ApplicationInfo): String =
        applicationInfo.loadLabel(pm).toString()
}

/**
 * The handoff detector's platform half: probes the known manager packages,
 * enumerates the installed apps, renders the package manifest the shared
 * resolver scans (`ghostlock-extract --resolve-handoff`) and keeps the
 * visibility audit.
 *
 * The rule core lives in the extractor (tools/extract_rs/src/handoff.rs),
 * shared with the CLI: executable-shaped ELF filter, token scan, KMI asset
 * names, KMI derivation (uname then the vendor module's vermagic), the
 * feasibility rules and the attempt order. This unit owns only what needs a
 * Context:
 *
 *  1. probe the known manager packages directly (`getPackageInfo`), which
 *     works under the OEM app-list gate because `getPackageInfo` is not one of
 *     the four APIs that gate controls and the packages are `<queries>`-declared;
 *  2. enumerate the rest of the installed apps as an additive source for
 *     unknown forks (this one *is* gated; it may return only the app itself);
 *  3. hand both, with each package's APK / split / native-lib locations, to
 *     the resolver as a JSON manifest.
 *
 * The visibility audit is a one-sided proof: a non-declared user app in the
 * enumeration proves the OS is not filtering it; an empty canary is
 * consistent with filtering (or with a device that has no third-party apps)
 * and is never proof.
 */
internal object ManagerScanner {
    const val PREF_KEY = "manager_package"

    /** The OEM app-list runtime permission (TAF 108-2022). */
    const val APP_LIST_PERMISSION = "com.android.permission.GET_INSTALLED_APPS"

    private const val CANARY_SAMPLE = 16

    /** The vendor module directory the resolver reads a vermagic from. */
    const val VENDOR_MODULES = "/vendor/lib/modules"

    /** Built-in KernelSU-family managers, priority order. */
    val BUILTIN = listOf(
        "me.weishu.kernelsu.pr",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.resukisu.resukisu",
        "org.bakasu.bakasu",
        "com.kowx712.supermanager",
    )

    /**
     * Known managers that are not built-in: probed and `<queries>`-declared so
     * an installed one is visible as a row ("installed; no late-load").
     */
    val EXTRA = listOf("com.sukisu.ultra")

    /** Every package probed directly; `<queries>` must cover this + Magisk. */
    val PROBE_PACKAGES = BUILTIN + EXTRA

    /**
     * Every package declared in `<queries>`: the probe list, the Magisk
     * packages (detected by the resolver), and the Shizuku manager. Used to
     * keep the canary from counting a declared package as proof of an
     * unfiltered enumeration.
     */
    val DECLARED_PACKAGES: List<String> =
        PROBE_PACKAGES + MagiskStage.PACKAGES + listOf("moe.shizuku.privileged.api")

    /**
     * The scan's detection result plus the visibility evidence the preflight,
     * the picker and `scan_test` report.
     */
    data class VisibilityAudit(
        val permissionDefined: Boolean,
        val permissionPackage: String?,
        val permissionGranted: Boolean,
        val enumerationCount: Int,
        val userAppCount: Int,
        val canaryCount: Int,
        val canary: List<String>,
        val declaredSeen: List<String>,
        val probedInstalled: List<String>,
    ) {
        val provenUnfiltered: Boolean get() = canaryCount > 0
        val possiblyFiltered: Boolean get() = !provenUnfiltered
        val canAsk: Boolean get() = permissionDefined && !permissionGranted

        /** One line for the log, `scan_test` and the run log. */
        fun summary(): String = buildString {
            append("app-list permission=")
            append(
                when {
                    !permissionDefined -> "undefined"
                    permissionGranted -> "granted"
                    else -> "defined(${permissionPackage ?: "?"}) not granted"
                },
            )
            append(" enumeration=").append(enumerationCount)
            append(" canary=").append(canaryCount)
        }
    }

    /** One scan's manifest and its visibility audit. */
    data class ManifestScan(val manifest: String, val visibility: VisibilityAudit)

    /** Scan installed managers. Blocking I/O only, no exec: call from Dispatchers.IO. */
    fun scan(context: Context, release: String, storedChoice: String?): ManifestScan =
        scan(AndroidPackageSource(context), release, storedChoice)

    internal fun scan(
        source: PackageSource,
        release: String,
        storedChoice: String?,
    ): ManifestScan {
        val self = source.selfPackage()
        val probed = LinkedHashMap<String, PackageInfo>()
        for (pkg in PROBE_PACKAGES) {
            source.packageInfo(pkg, 0)?.let { probed[pkg] = it }
        }
        val enumerated = source.installedPackages(0)
        val all = LinkedHashMap<String, PackageInfo>(probed)
        for (info in enumerated) {
            val pkg = info.packageName
            if (pkg == self || all.containsKey(pkg)) continue
            val app = info.applicationInfo ?: continue
            val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (system && pkg !in BUILTIN) continue
            all[pkg] = info
        }
        val packages = ArrayList<Map<String, Any?>>()
        for ((pkg, info) in all) {
            if (pkg == self) continue
            val app = info.applicationInfo ?: continue
            val label = runCatching { source.label(app) }.getOrDefault(pkg)
            val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            packages += linkedMapOf(
                "name" to pkg,
                "label" to label,
                "apk_path" to app.sourceDir,
                "split_apks" to (app.splitSourceDirs?.toList() ?: emptyList<String>()),
                "native_lib_dir" to app.nativeLibraryDir,
                "system" to system,
            )
        }
        val manifest = linkedMapOf<String, Any?>(
            "release" to release,
            "vendor_modules_dir" to VENDOR_MODULES,
            "stored_choice" to storedChoice,
            "self_package" to self,
            "packages" to packages,
        )
        return ManifestScan(
            ProfileDocument.renderJson(manifest),
            audit(source, self, enumerated, probed),
        )
    }

    /** The visibility evidence alone (enumeration, canary, app-list permission). */
    fun audit(context: Context): VisibilityAudit = audit(AndroidPackageSource(context))

    internal fun audit(source: PackageSource): VisibilityAudit {
        val self = source.selfPackage()
        val probed = LinkedHashMap<String, PackageInfo>()
        for (pkg in PROBE_PACKAGES) {
            source.packageInfo(pkg, 0)?.let { probed[pkg] = it }
        }
        return audit(source, self, source.installedPackages(0), probed)
    }

    private fun audit(
        source: PackageSource,
        self: String,
        enumerated: List<PackageInfo>,
        probed: Map<String, PackageInfo>,
    ): VisibilityAudit {
        val declared = DECLARED_PACKAGES.toSet()
        val installer = source.installerPackageName(self)
        val canary = ArrayList<String>()
        val declaredSeen = ArrayList<String>()
        var userApps = 0
        for (info in enumerated) {
            val app = info.applicationInfo ?: continue
            val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (!system) userApps++
            if (info.packageName in declared) declaredSeen += info.packageName
            if (!system && info.packageName != self && info.packageName != installer &&
                info.packageName !in declared
            ) {
                canary += info.packageName
            }
        }
        val permission = source.permissionInfo(APP_LIST_PERMISSION, 0)
        return VisibilityAudit(
            permissionDefined = permission != null,
            permissionPackage = permission?.packageName,
            permissionGranted = permission != null && source.isGranted(APP_LIST_PERMISSION),
            enumerationCount = enumerated.size,
            userAppCount = userApps,
            canaryCount = canary.size,
            canary = canary.take(CANARY_SAMPLE),
            declaredSeen = declaredSeen,
            probedInstalled = PROBE_PACKAGES.filter { it in probed },
        )
    }

    /** The app-list permission's support and grant state. */
    fun appListPermission(context: Context): AppListPermissionState =
        appListPermission(AndroidPackageSource(context))

    internal fun appListPermission(source: PackageSource): AppListPermissionState {
        val info = source.permissionInfo(APP_LIST_PERMISSION, 0)
        return AppListPermissionState(
            supported = info != null,
            definingPackage = info?.packageName,
            granted = info != null && source.isGranted(APP_LIST_PERMISSION),
        )
    }

    /**
     * A cheap presence check for the home badge — no payload scan, no exec:
     * the first installed manager of either family over the *usable* known
     * list. The run's precondition is the authority; this only keeps the
     * module card from claiming that a manager is missing when one is
     * installed. `EXTRA` (SukiSU Ultra) is deliberately excluded here: its
     * bundled ksud has no late-load, so a badge built on presence alone would
     * call it "ready"; the picker and the refusal name it instead.
     */
    fun installedManager(context: Context): String? {
        val pm = context.packageManager
        return (MagiskStage.PACKAGES + BUILTIN).firstOrNull { packageName ->
            runCatching { pm.getPackageInfo(packageName, 0) }.isSuccess
        }
    }
}
