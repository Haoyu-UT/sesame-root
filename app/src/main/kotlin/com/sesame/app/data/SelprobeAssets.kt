package com.sesame.app.data

import android.content.Context
import java.io.File

/**
 * Copies the packaged `libselprobe.so` from nativeLibraryDir into the flat
 * `guard-assets` directory so both GhostLock and timer `$0.conf` writers can
 * point `SELPROBE_BIN` (via `HANDOFF_ASSETS_DIR`) at one stable path.
 */
internal fun stageSelprobeNativeLibrary(context: Context, destDir: File): Boolean {
    val src = File(context.applicationInfo.nativeLibraryDir, "libselprobe.so")
    return stageSelprobeFile(src, destDir)
}

internal fun stageSelprobeFile(src: File, destDir: File): Boolean {
    if (!src.isFile) return false
    return runCatching {
        if (!destDir.isDirectory && !destDir.mkdirs()) return false
        val out = File(destDir, "libselprobe.so")
        val tmp = File(destDir, "libselprobe.so.tmp")
        src.copyTo(tmp, overwrite = true)
        if (!tmp.renameTo(out)) {
            tmp.copyTo(out, overwrite = true)
            tmp.delete()
        }
        out.setReadable(true, false)
        out.setExecutable(true, false)
        out.canExecute() && out.length() == src.length()
    }.getOrDefault(false)
}
