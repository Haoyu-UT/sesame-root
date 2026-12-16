package com.sesame.app.data

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File

/**
 * The live UMH carrier-node inventory. Enumerated inside the app only after
 * W1 (SELinux permissive), when the native UMH stage asks the app to confirm
 * the carrier pair: under Enforcing the app cannot read /dev.
 */
object CarrierNodes {
    /** Known-hot node names, hidden from the picker. */
    private val hiddenNames = setOf("ashmem", "metis", "ssc_screenshot_info")

    data class Node(
        val path: String,
        val major: Int,
        val minor: Int,
        val mode: Int,
        val hidden: Boolean,
    )

    /**
     * Hide every node that shares a minor with a hidden name. ashmem creates
     * per-process UUID aliases (`ashmem<binder-uuid>`) with the same minor as
     * `/dev/ashmem`; the insert keys on the minor, so an alias is exactly as
     * dangerous as the name it aliases.
     */
    fun applyHiddenMinors(nodes: List<Node>): List<Node> {
        val hiddenMinors = nodes.filter { it.hidden }.map { it.minor }.toSet()
        if (hiddenMinors.isEmpty()) return nodes
        return nodes.map {
            if (!it.hidden && it.minor in hiddenMinors) it.copy(hidden = true) else it
        }
    }

    /** Every char device under /dev (one level into subdirectories) with major 10. */
    fun enumerate(): List<Node> {
        val out = mutableListOf<Node>()
        fun scan(dir: File, depth: Int) {
            val children = dir.listFiles() ?: return
            for (child in children) {
                if (child.isDirectory) {
                    if (depth < 1) scan(child, depth + 1)
                    continue
                }
                describe(child.path)?.let(out::add)
            }
        }
        scan(File("/dev"), 0)
        return applyHiddenMinors(out).sortedWith(compareBy({ it.hidden }, { it.path }))
    }

    /**
     * The major of a userspace `struct stat.st_rdev`, which the kernel fills
     * with `new_encode_dev` (major bits 8..19) — **not** the in-memory
     * `dev_t` layout (`dev >> 20`) that an i_rdev kprobe shows.
     */
    fun devMajor(rdev: Long): Int = ((rdev shr 8) and 0xfff).toInt()

    /** The minor of the same `new_encode_dev` userspace encoding. */
    fun devMinor(rdev: Long): Int =
        ((rdev and 0xff) or ((rdev shr 12) and 0xfff00)).toInt()

    /** The node's major/minor from stat, or null when it is not a major-10 char device. */
    fun describe(path: String): Node? = try {
        val st = Os.stat(path)
        if ((st.st_mode and OsConstants.S_IFMT) != OsConstants.S_IFCHR) {
            null
        } else {
            val dev = st.st_rdev
            val major = devMajor(dev)
            if (major != 10) {
                null
            } else {
                Node(
                    path = path,
                    major = major,
                    minor = devMinor(dev),
                    mode = st.st_mode and 0x1ff,
                    hidden = isHidden(path),
                )
            }
        }
    } catch (_: ErrnoException) {
        null
    }

    fun isHidden(path: String): Boolean =
        hiddenNames.contains(File(path).name.lowercase())

    /** DAC-level openability as this process; the engine's real open is the gate. */
    fun openable(path: String): Boolean = try {
        Os.access(path, OsConstants.R_OK or OsConstants.W_OK)
    } catch (_: ErrnoException) {
        false
    }
}
