package com.sesame.app.data

import android.content.Context
import java.io.File

/**
 * Stages the per-KMI SecureGuard patch modules (`assets/modules/sgpatch-<kmi>.ko`)
 * into the run's working directory. The native exposes that directory to the
 * root script as `GHOSTLOCK_SGPATCH_DIR`, and the script's gate
 * (`sgpatch_load`, `docs/analysis/secureguard-patch-plan.md` §17) picks the
 * file by KMI after checking that a guard is loaded and the unit is armed.
 *
 * Best-effort by design: a missing asset is not an error here — the script logs
 * `staged=none` / `asset=missing` and the run continues.
 */
object SgpatchAssets {
    /** The variable the native reads into `RuntimeConfig::sgpatch_dir`. */
    const val ENV_DIR = "GHOSTLOCK_SGPATCH_DIR"

    /** Lab override for the gate's armed check (plan §18): an armed copy of the
     * guard loaded on an unlocked unit leaves `ro.boot.verifiedbootstate` at
     * orange, so the product gate would skip. Set only for a bench run. */
    const val ENV_FORCE = "GHOSTLOCK_SGPATCH_FORCE"

    /** The marker file whose presence enables [ENV_FORCE]; created by hand
     * (`adb shell su -c touch …/files/sgpatch.force`) and deleted after a bench. */
    const val FORCE_MARKER = "sgpatch.force"

    fun forceMarkerExists(context: Context): Boolean =
        File(context.filesDir, FORCE_MARKER).isFile

    /** The KMIs the tool builds one module each for (plan §15/§17). */
    val KMIS = listOf(
        "android12-5.10", "android13-5.15", "android14-6.1", "android15-6.6",
        "android17-6.18",
    )

    /**
     * Copies every bundled asset into [destDir] (rewriting only when the bytes
     * differ). Returns [destDir] when at least one asset exists, else null.
     */
    fun stage(context: Context, destDir: File): File? {
        val staged = mutableListOf<File>()
        for (kmi in KMIS) {
            val asset = "modules/sgpatch-$kmi.ko"
            val bytes = runCatching {
                context.assets.open(asset).use { it.readBytes() }
            }.getOrNull() ?: continue
            val out = File(destDir, "sgpatch-$kmi.ko")
            val current = runCatching { if (out.isFile) out.readBytes() else null }.getOrNull()
            if (current == null || !current.contentEquals(bytes)) {
                val ok = runCatching {
                    (destDir.isDirectory || destDir.mkdirs())
                    out.writeBytes(bytes)
                    true
                }.getOrDefault(false)
                if (!ok) continue
            }
            staged += out
        }
        return if (staged.isEmpty()) null else destDir
    }
}
