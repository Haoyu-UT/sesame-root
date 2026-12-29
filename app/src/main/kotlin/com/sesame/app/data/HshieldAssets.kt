package com.sesame.app.data

import android.content.Context
import java.io.File

/**
 * Stages bundled HONOR kernel_stp helper modules (`assets/modules/hshield-<release>.ko`)
 * into `guard-assets`. Flat filename carries the exact `uname -r` because AMG's
 * kernel enforces vermagic; the shell loader (`honor_hshield_load`) picks by exact
 * `uname -r` on HONOR only.
 */
object HshieldAssets {
    /** Exact `uname -r` releases the tool builds one module each for. */
    val RELEASES = listOf("6.1.157-android14-11-g2646292297b1")

    /** Copies every bundled hshield asset (rewriting only when bytes differ). */
    fun stage(context: Context, destDir: File): File? {
        val staged = mutableListOf<File>()
        for (release in RELEASES) {
            val asset = "modules/hshield-$release.ko"
            val bytes = runCatching {
                context.assets.open(asset).use { it.readBytes() }
            }.getOrNull() ?: continue
            val out = File(destDir, "hshield-$release.ko")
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
