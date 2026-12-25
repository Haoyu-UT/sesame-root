package com.sesame.app.data

import android.content.Context
import java.io.File

/**
 * Stages the bundled per-KMI vivo guard neutralisation helper modules
 * (`assets/modules/vgo-helper-<kmi>.ko`) into the run's working directory.
 * The native exposes that directory to the rooted child as
 * `GHOSTLOCK_GUARD_HELPER_DIR`; when the guard's load gate is cleared through
 * the exploit write primitive, the helper zeroes the remaining open-path
 * kprobe pre_handlers from kernel space.  Best-effort: missing assets leave
 * the variable unset and the native falls back to the write primitive for
 * every target.
 */
object GuardHelperAssets {
    /** The variable the native reads into RuntimeConfig::guard_helper_dir. */
    const val ENV_DIR = "GHOSTLOCK_GUARD_HELPER_DIR"

    /** The KMIs for which a helper asset is bundled (same set as sgpatch). */
    val KMIS = listOf(
        "android12-5.10", "android13-5.15", "android14-6.1", "android15-6.6",
        "android17-6.18",
    )

    fun stage(context: Context, destDir: File): File? {
        val staged = mutableListOf<File>()
        for (kmi in KMIS) {
            val asset = "modules/vgo-helper-$kmi.ko"
            val bytes = runCatching {
                context.assets.open(asset).use { it.readBytes() }
            }.getOrNull() ?: continue
            val out = File(destDir, "vgo-helper-$kmi.ko")
            val current = runCatching { if (out.isFile) out.readBytes() else null }.getOrNull()
            if (current == null || !current.contentEquals(bytes)) {
                val ok = runCatching {
                    destDir.isDirectory || destDir.mkdirs()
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
